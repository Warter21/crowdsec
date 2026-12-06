<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

const IMPORT_MAX_BYTES = 5 * 1024 * 1024;
const DURATION_RE      = '~^(\d+[smhd])+$~';

/* "Allow" button: allowlist that receives the IP / range */
const ALLOW_LIST       = 'dashboard';

/* IPv4 / IPv6 address or CIDR range */
function isIpOrRange(string $v): bool
{
    if (filter_var($v, FILTER_VALIDATE_IP)) {
        return true;
    }

    if (substr_count($v, '/') !== 1) {
        return false;
    }

    [$ip, $prefix] = explode('/', $v);

    if (!ctype_digit($prefix)) {
        return false;
    }

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $max = 32;
    } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $max = 128;
    } else {
        return false;
    }

    return (int)$prefix <= $max;
}

/* Runs a command, feeds $stdin to it. Returns [exit code, output] */
function runWithStdin(string $cmd, string $stdin): array
{
    $proc = proc_open(
        $cmd,
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes
    );

    if (!is_resource($proc)) {
        return [1, 'Could not start the command.'];
    }

    $len = strlen($stdin);
    $off = 0;

    while ($off < $len) {
        $n = fwrite($pipes[0], substr($stdin, $off, 65536));

        if ($n === false || $n === 0) {
            break;
        }

        $off += $n;
    }

    fclose($pipes[0]);

    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);

    fclose($pipes[1]);
    fclose($pipes[2]);

    $code = proc_close($proc);

    $text = preg_replace('/\e\[[0-9;]*m/', '', trim($out . "\n" . $err));

    return [$code, trim($text)];
}

/* Handles the uploaded file of the import form */
function importDecisions(): array
{
    $fail = fn(string $msg) => ['success' => false, 'message' => $msg];

    if (!hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) {
        return $fail('Invalid request.');
    }

    $f = $_FILES['file'] ?? null;

    if (
        !$f
        || $f['error'] !== UPLOAD_ERR_OK
        || !is_uploaded_file($f['tmp_name'])
    ) {
        return $fail('Upload failed (check upload_max_filesize / post_max_size).');
    }

    if ($f['size'] <= 0 || $f['size'] > IMPORT_MAX_BYTES) {
        return $fail('The file must be between 1 byte and 5 MB.');
    }

    $content = (string)file_get_contents($f['tmp_name']);

    $format   = (string)($_POST['format'] ?? 'values');
    $duration = trim((string)($_POST['duration'] ?? '')) ?: '24h';
    $type     = (string)($_POST['type'] ?? 'ban');
    $reason   = trim(preg_replace('/[\x00-\x1F\x7F]/', '', (string)($_POST['reason'] ?? '')));
    $reason   = mb_substr($reason !== '' ? $reason : 'import', 0, 100);

    if (!in_array($format, ['values', 'csv', 'json'], true)) {
        return $fail('Unknown format.');
    }

    if (!in_array($type, ['ban', 'captcha', 'throttle'], true)) {
        return $fail('Unknown decision type.');
    }

    if (!preg_match(DURATION_RE, $duration)) {
        return $fail('Invalid duration (examples: 30m, 12h, 7d, 1h30m).');
    }

    $base = 'sudo cscli decisions import --input - --batch 1000'
          . ' --duration ' . escapeshellarg($duration)
          . ' --reason '   . escapeshellarg($reason)
          . ' --type '     . escapeshellarg($type);

    $runs    = [];   // label => [command, stdin]
    $summary = [];

    if ($format === 'values') {

        // plain list: keep IPs / CIDRs, drop comments and junk lines
        $ips     = [];
        $ranges  = [];
        $skipped = 0;

        $content = preg_replace('/^\xEF\xBB\xBF/', '', $content);

        foreach (preg_split('/\R/', $content) as $line) {

            $line = trim($line);

            if ($line === '' || $line[0] === '#' || $line[0] === ';') {
                continue;
            }

            $token = preg_split('/[\s;#,]+/', $line, 2)[0];

            if (!isIpOrRange($token)) {
                $skipped++;
                continue;
            }

            if (str_contains($token, '/')) {
                $ranges[$token] = true;
            } else {
                $ips[$token] = true;
            }
        }

        if (!$ips && !$ranges) {
            return $fail('No valid IP or CIDR found in the file.');
        }

        $summary[] = count($ips) . ' IPs, ' . count($ranges) . ' ranges found'
                   . ($skipped ? ', ' . $skipped . ' invalid lines skipped' : '');

        if ($ips) {
            $runs['IPs'] = [
                $base . ' --format values --scope Ip',
                implode("\n", array_keys($ips)) . "\n",
            ];
        }

        if ($ranges) {
            $runs['Ranges'] = [
                $base . ' --format values --scope Range',
                implode("\n", array_keys($ranges)) . "\n",
            ];
        }

    } else {

        // csv / json: passed to cscli as it is
        $runs[strtoupper($format)] = [
            $base . ' --format ' . $format,
            $content,
        ];
    }

    $ok = true;

    foreach ($runs as $label => [$cmd, $stdin]) {

        [$code, $out] = runWithStdin($cmd, $stdin);

        $ok = $ok && $code === 0;

        $summary[] = $label . ': '
                   . ($code === 0 ? 'OK' : 'failed (exit ' . $code . ')')
                   . ($out !== '' ? "\n" . mb_substr($out, 0, 800) : '');
    }

    return ['success' => $ok, 'message' => implode("\n", $summary)];
}

function runCmd(string $cmd): string
{
    return trim(shell_exec($cmd . ' 2>/dev/null') ?? '');
}

function getDecisions(): array
{
    $json = runCmd('sudo cscli decisions list -o json');
    $data = json_decode($json, true);

    return is_array($data) ? $data : [];
}

if (isset($_GET['ajax'])) {

    header('Content-Type: application/json');

    echo json_encode(
        getDecisions(),
        JSON_UNESCAPED_UNICODE
    );

    exit;
}

/* ---------------------------------------------------------
 * Ban / Unban (POST + CSRF token only)
 * ------------------------------------------------------- */

function jsonOut(bool $ok, string $message = '')
{
    header('Content-Type: application/json');

    echo json_encode(
        ['success' => $ok, 'message' => $message],
        JSON_UNESCAPED_UNICODE
    );

    exit;
}

function csrfOk(): bool
{
    return hash_equals(
        $_SESSION['csrf'],
        (string)($_POST['csrf'] ?? '')
    );
}

/* Runs a command, returns [exit code, cleaned output] */
function execCmd(string $cmd): array
{
    $out  = [];
    $code = 0;

    exec($cmd . ' 2>&1', $out, $code);

    return [
        $code,
        trim(preg_replace('/\e\[[0-9;]*m/', '', implode("\n", $out))),
    ];
}

if (isset($_POST['unban'])) {

    if (!csrfOk()) {
        jsonOut(false, 'Invalid request.');
    }

    $id = (int)($_POST['id'] ?? 0);

    if ($id <= 0) {
        jsonOut(false, 'Invalid decision ID.');
    }

    [$code, $text] = execCmd('sudo cscli decisions delete --id ' . $id);

    jsonOut(
        $code === 0,
        $code === 0
            ? 'Decision ' . $id . ' removed.'
            : 'Unban failed (exit ' . $code . ')' . ($text !== '' ? ":\n" . $text : '')
    );
}

/* Allow: add the IP / range to the allowlist, then remove the decision */
if (isset($_POST['allow'])) {

    if (!csrfOk()) {
        jsonOut(false, 'Invalid request.');
    }

    $id    = (int)($_POST['id'] ?? 0);
    $value = trim((string)($_POST['value'] ?? ''));

    if ($id <= 0 || !isIpOrRange($value)) {
        jsonOut(false, 'Invalid decision (only IPs and ranges can be allowed).');
    }

    // create the allowlist when it does not exist yet
    $lists = json_decode(runCmd('sudo cscli allowlists list -o json'), true);

    if (is_array($lists) && isset($lists['allowlists'])) {
        $lists = $lists['allowlists'];
    }

    $names = [];

    foreach ((array)$lists as $key => $l) {
        if (is_array($l) && isset($l['name'])) {
            $names[] = $l['name'];
        } elseif (is_string($key)) {
            $names[] = $key;
        }
    }

    if (!in_array(ALLOW_LIST, $names, true)) {
        execCmd(
            'sudo cscli allowlists create ' . escapeshellarg(ALLOW_LIST)
            . ' -d ' . escapeshellarg('Added from the dashboard')
        );
    }

    [$code, $text] = execCmd(
        'sudo cscli allowlists add ' . escapeshellarg(ALLOW_LIST)
        . ' ' . escapeshellarg($value)
        . ' -d ' . escapeshellarg('Allowed from the Decisions page')
    );

    $already = stripos($text, 'already') !== false || stripos($text, 'exist') !== false;

    if ($code !== 0 && !$already) {
        jsonOut(
            false,
            'Allow failed (exit ' . $code . ')' . ($text !== '' ? ":\n" . $text : '')
        );
    }

    [$code, $text] = execCmd('sudo cscli decisions delete --id ' . $id);

    jsonOut(
        $code === 0,
        $code === 0
            ? $value . ' added to the "' . ALLOW_LIST . '" allowlist, decision ' . $id . ' removed.'
            : 'Allowlisted, but removing the decision failed (exit ' . $code . ')'
                . ($text !== '' ? ":\n" . $text : '')
    );
}

/* POST bigger than post_max_size arrives empty */
if (
    $_SERVER['REQUEST_METHOD'] === 'POST'
    && empty($_POST)
    && empty($_FILES)
    && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0
) {
    header('Content-Type: application/json');

    echo json_encode([
        'success' => false,
        'message' => 'The upload is too large (check post_max_size / upload_max_filesize in php.ini).',
    ]);

    exit;
}

if (isset($_POST['import'])) {

    header('Content-Type: application/json');

    set_time_limit(300);

    echo json_encode(importDecisions(), JSON_UNESCAPED_UNICODE);

    exit;
}

if (isset($_POST['ban'])) {

    if (!csrfOk()) {
        jsonOut(false, 'Invalid request.');
    }

    $target   = trim((string)($_POST['target'] ?? ''));
    $reason   = trim(preg_replace('/[\x00-\x1F\x7F]/', '', (string)($_POST['reason'] ?? '')));
    $reason   = mb_substr($reason !== '' ? $reason : 'manual', 0, 100);
    $duration = trim((string)($_POST['duration'] ?? '')) ?: '8760h';

    if (!isIpOrRange($target)) {
        jsonOut(false, 'Invalid value (expected an IP address or a CIDR range).');
    }

    if (!preg_match(DURATION_RE, $duration)) {
        jsonOut(false, 'Invalid duration (examples: 30m, 12h, 7d, 1h30m).');
    }

    [$code, $text] = execCmd(
        'sudo cscli decisions add '
        . (str_contains($target, '/') ? '--range ' : '--ip ')
        . escapeshellarg($target)
        . ' --duration ' . escapeshellarg($duration)
        . ' --reason '   . escapeshellarg($reason)
    );

    jsonOut(
        $code === 0,
        $code === 0
            ? 'Banned ' . $target . ' for ' . $duration . '.'
            : 'Ban failed (exit ' . $code . ')' . ($text !== '' ? ":\n" . $text : '')
    );
}

?>
<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Decisions</title>

<script>
(function () {
    var t = null;
    try { t = localStorage.getItem('theme'); } catch (e) {}
    if (!t) {
        t = (window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches)
            ? 'dark' : 'light';
    }
    document.documentElement.setAttribute('data-bs-theme', t);

    var sb = null;
    try { sb = localStorage.getItem('sidebar'); } catch (e) {}
    document.documentElement.setAttribute('data-sidebar', sb === 'collapsed' ? 'collapsed' : 'expanded');
})();
</script>


<link
href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"
rel="stylesheet">

<link
href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css"
rel="stylesheet">

<link href="nav.css" rel="stylesheet">

<style>

body{
    background:#f5f6f8;
}

[data-bs-theme="dark"] body{
    background:#161a1d;
}

/* dark mode: keep the "dark" elements visible */
[data-bs-theme="dark"] .btn-dark{
    --bs-btn-color:#000;
    --bs-btn-bg:#adb5bd;
    --bs-btn-border-color:#adb5bd;
    --bs-btn-hover-color:#000;
    --bs-btn-hover-bg:#ced4da;
    --bs-btn-hover-border-color:#ced4da;
    --bs-btn-active-color:#000;
    --bs-btn-active-bg:#ced4da;
    --bs-btn-active-border-color:#ced4da;
    --bs-btn-disabled-color:#000;
    --bs-btn-disabled-bg:#adb5bd;
    --bs-btn-disabled-border-color:#adb5bd;
}

[data-bs-theme="dark"] .card.bg-dark{
    background-color:#495057 !important;
}

.btn-group{
    flex-wrap:wrap;
}

.smallmono{
    font-family:monospace;
}

#loading{
    display:none;
}

</style>

</head>

<body>

<div class="container-fluid py-4">

<?php require __DIR__ . '/nav.php'; renderSidebar('decisions'); ?>

<h1 class="mb-4">
<?= pageIcon('decisions') ?>CrowdSec Decisions
</h1>


<div class="row mb-4 align-items-stretch">

    <div class="col-md-3 mb-3 mb-md-0">

        <div class="card bg-primary text-white h-100">

            <div class="card-body text-center d-flex flex-column justify-content-center">

                <h2 id="decisionCount">0</h2>

                <div>Active Decisions 🛡</div>

                <div class="small mt-1" id="manualCount">0 manual</div>

            </div>

        </div>

    </div>

    <div class="col-md-9">

        <div class="card h-100">

            <div class="card-header">
                📥 Import Decisions
            </div>

            <div class="card-body">

                <form id="importForm" enctype="multipart/form-data">

                    <input
                        type="hidden"
                        name="csrf"
                        value="<?= htmlspecialchars($_SESSION['csrf']) ?>">

                    <div class="row g-2">

                        <div class="col-md-5">

                            <input
                                type="file"
                                class="form-control"
                                name="file"
                                accept=".txt,.list,.csv,.json,text/plain"
                                required>

                        </div>

                        <div class="col-md-3">

                            <select class="form-select" name="format">
                                <option value="values">Plain list (IP / CIDR per line)</option>
                                <option value="csv">CSV</option>
                                <option value="json">JSON</option>
                            </select>

                        </div>

                        <div class="col-md-2">

                            <input
                                class="form-control"
                                name="duration"
                                value="24h"
                                placeholder="duration">

                        </div>

                        <div class="col-md-2">

                            <select class="form-select" name="type">
                                <option value="ban">ban</option>
                                <option value="captcha">captcha</option>
                                <option value="throttle">throttle</option>
                            </select>

                        </div>

                        <div class="col-md-9">

                            <input
                                class="form-control"
                                name="reason"
                                value="import"
                                placeholder="reason">

                        </div>

                        <div class="col-md-3">

                            <button
                                id="importBtn"
                                class="btn btn-primary w-100">

                                Import

                            </button>

                        </div>

                    </div>

                </form>

                <div
                    id="importResult"
                    class="alert mt-3 mb-0 d-none"
                    style="white-space:pre-wrap;word-break:break-word">
                </div>

            </div>

        </div>

    </div>

</div>

<div
    id="actionResult"
    class="alert mb-4 d-none"
    style="white-space:pre-wrap;word-break:break-word">
</div>

<div class="card mb-4">

    <div class="card-header">
        Manual Ban
    </div>

    <div class="card-body">

        <form id="banForm">

            <div class="row g-2">

                <div class="col-md-4">

                    <input
                        class="form-control"
                        name="target"
                        placeholder="IP vagy CIDR"
                        required>

                </div>

                <div class="col-md-3">

                    <input
                        class="form-control"
                        name="reason"
                        value="manual">

                </div>

                <div class="col-md-2">

                    <input
                        class="form-control"
                        name="duration"
                        value="8760h">

                </div>

                <div class="col-md-3">

                    <button
                        class="btn btn-danger w-100">

                        Ban

                    </button>

                </div>

            </div>

        </form>

    </div>

</div>

<div class="card">

    <div class="card-header">
        Active Decisions
    </div>

    <div class="table-responsive">

        <table class="table table-striped table-hover mb-0">

            <thead>

            <tr>

                <th>Decision ID</th>
                <th>IP / Range</th>
                <th>Scope</th>
                <th>Scenario</th>
                <th>Origin</th>
                <th>Type</th>
                <th>Duration</th>
                <th></th>

            </tr>

            </thead>

            <tbody id="decisionTable">

            </tbody>

        </table>

    </div>

</div>

</div>

<script>

const CSRF = <?= json_encode($_SESSION['csrf']) ?>;
const ALLOW_LIST = <?= json_encode(ALLOW_LIST) ?>;

function showAction(ok, msg)
{
    const box =
        document.getElementById('actionResult');

    box.className =
        'alert mb-4 alert-' + (ok ? 'success' : 'danger');

    box.textContent = msg || '';

    if (ok) {
        setTimeout(
            () => { box.className = 'alert mb-4 d-none'; },
            6000
        );
    }
}

async function postAction(formData)
{
    try {

        const response =
            await fetch('', { method:'POST', body:formData });

        const data =
            await response.json();

        showAction(data.success, data.message);

        return !!data.success;

    } catch (err) {

        showAction(
            false,
            'Request failed: unexpected server response.'
        );

        return false;
    }
}

function esc(value)
{
    return String(value ?? '').replace(
        /[&<>"']/g,
        c => ({
            '&':'&amp;',
            '<':'&lt;',
            '>':'&gt;',
            '"':'&quot;',
            "'":'&#39;'
        }[c])
    );
}

async function loadDecisions()
{
    const response =
        await fetch('?ajax=1&t=' + Date.now());

    const data =
        await response.json();

    // Minden decision külön sor lesz. Azok az alertek, amiknek
    // már nincs aktív decisionjük (decisions: []), kimaradnak.
    const rows = [];

    let manualCount = 0;

    (Array.isArray(data) ? data : []).forEach(alert => {

        (alert.decisions ?? []).forEach(decision => {

            rows.push({ alert, decision });

            if ((decision.origin ?? '').toLowerCase() === 'cscli') {
                manualCount++;
            }

        });

    });

    document.getElementById(
        'decisionCount'
    ).innerText = rows.length;

    document.getElementById(
        'manualCount'
    ).innerText = manualCount + ' manual';

    let html = '';

    rows.forEach(({ alert, decision }) => {

        const value =
            decision.value ?? alert.source?.value ?? '';

        const scope =
            String(decision.scope ?? alert.source?.scope ?? '')
                .toLowerCase();

        const canAllow =
            scope === 'ip' || scope === 'range';

        html += `
        <tr>

            <td>${esc(decision.id)}</td>

            <td class="smallmono">
                ${esc(decision.value
                    ?? alert.source?.value)}
            </td>

            <td>
                ${esc(decision.scope
                    ?? alert.source?.scope)}
            </td>

            <td>
                ${esc(decision.scenario
                    ?? alert.scenario)}
            </td>

            <td>
                ${esc(decision.origin)}
            </td>

            <td>
                ${esc(decision.type)}
            </td>

            <td>
                ${esc(decision.duration)}
            </td>

            <td>

                <div class="d-flex gap-1">

                    <button
                        class="btn btn-success btn-sm"
                        onclick="unban(${Number(decision.id)})">

                        Unban

                    </button>

                    <button
                        class="btn btn-outline-primary btn-sm"
                        data-id="${Number(decision.id)}"
                        data-value="${esc(value)}"
                        title="Remove the decision and allowlist this address"
                        ${canAllow ? '' : 'disabled'}
                        onclick="allowIp(this)">

                        Allow

                    </button>

                </div>

            </td>

        </tr>`;
    });

    document.getElementById(
        'decisionTable'
    ).innerHTML = html;
}

async function allowIp(btn)
{
    const value = btn.dataset.value;

    if (!confirm(
        'Allow ' + value + '?\n\n'
        + 'The decision is removed and the address is added to the "'
        + ALLOW_LIST
        + '" allowlist, so CrowdSec will not ban it again.'
    ))
        return;

    const formData = new FormData();

    formData.append('allow', '1');
    formData.append('csrf', CSRF);
    formData.append('id', btn.dataset.id);
    formData.append('value', value);

    await postAction(formData);

    setTimeout(loadDecisions, 500);
}

async function unban(id)
{
    if (!confirm('Unban?'))
        return;

    const formData = new FormData();

    formData.append('unban', '1');
    formData.append('csrf', CSRF);
    formData.append('id', id);

    await postAction(formData);

    setTimeout(
        loadDecisions,
        500
    );
}

document
.getElementById('banForm')
.addEventListener(
    'submit',
    async function(e)
{
    e.preventDefault();

    const formData =
        new FormData(this);

    formData.append(
        'ban',
        '1'
    );

    formData.append(
        'csrf',
        CSRF
    );

    const ok =
        await postAction(formData);

    if (ok) {
        this.reset();
    }

    setTimeout(
        loadDecisions,
        500
    );
});

document
.getElementById('importForm')
.addEventListener(
    'submit',
    async function(e)
{
    e.preventDefault();

    const btn  = document.getElementById('importBtn');
    const box  = document.getElementById('importResult');
    const form = this;

    const formData = new FormData(form);

    formData.append('import', '1');

    const label = btn.textContent;

    btn.disabled    = true;
    btn.textContent = 'Importing…';

    box.className   = 'alert alert-info mt-3 mb-0';
    box.textContent = 'Importing, please wait…';

    try {

        const response =
            await fetch('', { method:'POST', body:formData });

        const data =
            await response.json();

        box.className =
            'alert mt-3 mb-0 alert-'
            + (data.success ? 'success' : 'danger');

        box.textContent = data.message ?? '';

        if (data.success) {
            form.reset();
        }

    } catch (err) {

        box.className   = 'alert alert-danger mt-3 mb-0';
        box.textContent =
            'Import failed: unexpected server response.';
    }

    btn.disabled    = false;
    btn.textContent = label;

    setTimeout(loadDecisions, 500);
});

loadDecisions();

setInterval(
    loadDecisions,
    10000
);

</script>

</body>
</html>
