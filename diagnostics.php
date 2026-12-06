<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

const TYPE_RE         = '~^[A-Za-z0-9_.-]{1,50}$~';
const PLUGIN_RE       = '~^[A-Za-z0-9_.-]{1,64}$~';
const EXPLAIN_MAX_LEN = 20000;
const EXPLAIN_MAX_LINES = 100;

/* Notification plugins run as the unprivileged "plugin_config" user, which
   cannot use a private TMPDIR (e.g. /tmp/user/0 from libpam-tmpdir). The test
   therefore runs through env with TMPDIR=/tmp (see the sudoers line in README). */
const CSCLI_BIN = '/usr/bin/cscli';
const ENV_BIN   = '/usr/bin/env';

/* ---------------------------------------------------------
 * Helpers
 * ------------------------------------------------------- */

function runCmd(string $cmd): string
{
    return trim(shell_exec($cmd . ' 2>/dev/null') ?? '');
}

function h(mixed $v): string
{
    return htmlspecialchars((string)$v, ENT_QUOTES);
}

function cleanAnsi(string $s): string
{
    return preg_replace('/\e\[[0-9;]*m/', '', $s);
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

    return [$code, trim(cleanAnsi($out . "\n" . $err))];
}

/* Notification plugins from `cscli notifications list`.
   The JSON output has no "active" / "profile" information, so the table of the
   human output is parsed (JSON is only a fallback for the names). */
function getNotifications(): array
{
    $out = [];

    $text = runCmd('sudo cscli notifications list --color no');

    foreach (preg_split('/\R/', $text) as $line) {

        // separators (box drawing / dashes) and empty lines
        if (trim($line) === '' || preg_match('/^[\s\-\x{2500}-\x{257F}+|]+$/u', $line)) {
            continue;
        }

        $line   = trim(preg_replace('/[\x{2502}\x{2503}|]/u', ' ', $line));
        $tokens = preg_split('/\s+/u', $line);

        if (count($tokens) < 2 || $tokens[0] === 'Active' || $tokens[0] === 'Name') {
            continue;
        }

        // first column is the active marker; tolerate a missing one
        $active = null;

        if (!preg_match('/^[A-Za-z0-9_.-]+$/', $tokens[0])) {
            $active = str_contains($tokens[0], "\u{2714}");   // check mark
            array_shift($tokens);
        }

        if (!isset($tokens[0]) || !preg_match(PLUGIN_RE, $tokens[0])) {
            continue;
        }

        $out[$tokens[0]] = [
            'name'     => $tokens[0],
            'type'     => $tokens[1] ?? '',
            'active'   => $active,
            'profiles' => implode(', ', array_slice($tokens, 2)),
        ];
    }

    if (!$out) {

        // fallback: JSON (field names differ between versions)
        $data = json_decode(runCmd('sudo cscli notifications list -o json'), true);

        if (is_array($data) && isset($data['notifications'])) {
            $data = $data['notifications'];
        }

        foreach ((array)$data as $key => $n) {

            if (!is_array($n)) {
                continue;
            }

            $n    = array_change_key_case($n, CASE_LOWER);
            $name = (string)($n['name'] ?? (is_string($key) ? $key : ''));

            if ($name === '') {
                continue;
            }

            $profiles = $n['profiles'] ?? $n['profile_names'] ?? $n['profile'] ?? [];

            $out[$name] = [
                'name'     => $name,
                'type'     => (string)($n['type'] ?? ''),
                'active'   => isset($n['active']) ? (bool)$n['active'] : null,
                'profiles' => is_array($profiles)
                    ? implode(', ', array_map('strval', $profiles))
                    : (string)$profiles,
            ];
        }
    }

    ksort($out);

    return array_values($out);
}

/* One small POST form (button) with CSRF token */
function actionForm(
    string $action,
    string $label,
    string $class,
    string $confirm = '',
    array $fields = [],
    bool $disabled = false
): void {
    ?>
    <form
        method="post"
        class="m-0"
        <?php if ($confirm !== ''): ?>
        onsubmit="return confirm(<?= h(json_encode($confirm, JSON_UNESCAPED_UNICODE)) ?>);"
        <?php endif; ?>>

        <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
        <input type="hidden" name="action" value="<?= h($action) ?>">

        <?php foreach ($fields as $name => $value): ?>
            <input type="hidden" name="<?= h($name) ?>" value="<?= h($value) ?>">
        <?php endforeach; ?>

        <button
            type="submit"
            class="<?= h($class) ?>"
            <?= $disabled ? 'disabled' : '' ?>>
            <?= $label ?>
        </button>

    </form>
    <?php
}

/* ---------------------------------------------------------
 * Actions (POST + CSRF only)
 * ------------------------------------------------------- */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    set_time_limit(90);

    $token  = (string)($_POST['csrf'] ?? '');
    $action = (string)($_POST['action'] ?? '');

    if (!hash_equals($_SESSION['csrf'], $token)) {

        $_SESSION['flash'] = ['type' => 'danger', 'text' => 'Invalid request.'];

    } elseif ($action === 'explain') {

        $logType = trim((string)($_POST['logtype'] ?? ''));
        $lines   = trim(str_replace("\r\n", "\n", (string)($_POST['lines'] ?? '')));
        $verbose = !empty($_POST['verbose']);
        $fail    = !empty($_POST['failures']);

        $error = null;

        if (!preg_match(TYPE_RE, $logType)) {
            $error = 'Invalid log type (e.g. syslog, apache2, nginx).';
        } elseif ($lines === '') {
            $error = 'Paste at least one log line.';
        } elseif (strlen($lines) > EXPLAIN_MAX_LEN || substr_count($lines, "\n") + 1 > EXPLAIN_MAX_LINES) {
            $error = 'Too much input (max. ' . EXPLAIN_MAX_LINES . ' lines / '
                   . intdiv(EXPLAIN_MAX_LEN, 1000) . ' KB).';
        }

        if ($error !== null) {

            $_SESSION['flash'] = ['type' => 'danger', 'text' => $error];

        } else {

            [$code, $out] = runWithStdin(
                'timeout 60 sudo cscli explain --type ' . escapeshellarg($logType)
                . ' --file -'
                . ($verbose ? ' -v' : '')
                . ($fail ? ' --failures' : ''),
                $lines . "\n"
            );

            $_SESSION['explain'] = [
                'type'     => $logType,
                'lines'    => $lines,
                'verbose'  => $verbose,
                'failures' => $fail,
                'code'     => $code,
                'output'   => mb_substr($out, 0, 60000),
            ];
        }

    } elseif ($action === 'notif_test') {

        $name = trim((string)($_POST['name'] ?? ''));

        if (!preg_match(PLUGIN_RE, $name)) {

            $_SESSION['flash'] = ['type' => 'danger', 'text' => 'Invalid plugin name.'];

        } else {

            $output = [];
            $code   = 0;

            exec(
                'timeout 30 sudo ' . ENV_BIN . ' TMPDIR=/tmp ' . CSCLI_BIN
                . ' notifications test ' . escapeshellarg($name) . ' 2>&1',
                $output,
                $code
            );

            $text = cleanAnsi(trim(implode("\n", $output)));

            $_SESSION['flash'] = [
                'type' => $code === 0 ? 'success' : 'danger',
                'text' => 'Test ' . $name
                    . ($code === 0 ? ' sent' : ' failed (exit ' . $code . ')')
                    . ($text !== '' ? ":\n" . $text : ''),
            ];
        }

    } else {

        $_SESSION['flash'] = ['type' => 'danger', 'text' => 'Unknown action.'];
    }

    header('Location: diagnostics.php' . ($action === 'explain' ? '#explain' : '#notifications'));
    exit;
}

$flash   = $_SESSION['flash'] ?? null;
$explain = $_SESSION['explain'] ?? null;

unset($_SESSION['flash'], $_SESSION['explain']);

/* ---------------------------------------------------------
 * Data
 * ------------------------------------------------------- */

$plugins = getNotifications();

?>

<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Diagnostics</title>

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

.flash{
    white-space:pre-wrap;
    word-break:break-word;
    font-family:monospace;
}

.explain-out{
    font-family:monospace;
    font-size:.85rem;
    white-space:pre;
    max-height:600px;
    overflow:auto;
    margin:0;
}

</style>

</head>

<body>

<div class="container-fluid py-4">

<?php require __DIR__ . '/nav.php'; renderSidebar('diagnostics'); ?>

<h1 class="mb-4">
<?= pageIcon('diagnostics') ?>CrowdSec Diagnostics
</h1>


<?php if ($flash): ?>

<div class="alert alert-<?= h($flash['type']) ?> flash">
    <?= h($flash['text']) ?>
</div>

<?php endif; ?>

<div class="card mb-4" id="explain">

    <div class="card-header">
        🔎 Explain Log Lines
    </div>

    <div class="card-body">

        <form method="post" class="m-0" id="explainForm">

            <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
            <input type="hidden" name="action" value="explain">

            <div class="mb-2">
                <textarea
                    class="form-control smallmono"
                    name="lines"
                    rows="5"
                    placeholder="Paste one or more log lines here..."
                    spellcheck="false"
                    required><?= h($explain['lines'] ?? '') ?></textarea>
            </div>

            <div class="row g-2 align-items-center">

                <div class="col-md-3">
                    <input
                        class="form-control smallmono"
                        name="logtype"
                        list="logTypes"
                        value="<?= h($explain['type'] ?? '') ?>"
                        placeholder="log type (e.g. syslog)"
                        autocomplete="off"
                        required>

                    <datalist id="logTypes">
                        <option value="syslog">
                        <option value="apache2">
                        <option value="nginx">
                        <option value="modsecurity">
                        <option value="haproxy">
                        <option value="traefik">
                        <option value="caddy">
                    </datalist>
                </div>

                <div class="col-md-5">

                    <div class="form-check form-check-inline">
                        <input
                            class="form-check-input"
                            type="checkbox"
                            name="verbose"
                            value="1"
                            id="optVerbose"
                            <?= !empty($explain['verbose']) ? 'checked' : '' ?>>
                        <label class="form-check-label" for="optVerbose">
                            verbose (show every change)
                        </label>
                    </div>

                    <div class="form-check form-check-inline">
                        <input
                            class="form-check-input"
                            type="checkbox"
                            name="failures"
                            value="1"
                            id="optFailures"
                            <?= !empty($explain['failures']) ? 'checked' : '' ?>>
                        <label class="form-check-label" for="optFailures">
                            only failed lines
                        </label>
                    </div>

                </div>

                <div class="col-md-4 text-md-end">
                    <button class="btn btn-primary px-4" id="explainBtn">
                        Explain
                    </button>
                </div>

            </div>

            <div class="form-text">
                The log type is the <code>type</code> label of the acquisition
                (e.g. <code>syslog</code> for auth.log, <code>apache2</code> for Apache logs).
                Max. <?= EXPLAIN_MAX_LINES ?> lines.
            </div>

        </form>

    </div>

</div>

<?php if ($explain): ?>

<div class="card mb-4">

    <div class="card-header">
        Result
        <span class="text-muted small ms-1">
            type: <?= h($explain['type']) ?>
        </span>
        <?php if ($explain['code'] !== 0): ?>
            <span class="badge bg-danger ms-1">exit <?= (int)$explain['code'] ?></span>
        <?php endif; ?>
    </div>

    <div class="card-body">

        <?php if (trim($explain['output']) === ''): ?>
            <span class="text-muted">The command returned no output.</span>
        <?php else: ?>
            <pre class="explain-out"><?= h($explain['output']) ?></pre>
        <?php endif; ?>

    </div>

</div>

<?php endif; ?>

<div class="card" id="notifications">

    <div class="card-header">
        🔔 Notification Plugins
    </div>

    <div class="table-responsive">

        <table class="table table-striped table-hover mb-0 align-middle">

            <thead>

            <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Active</th>
                <th>Profiles</th>
                <th></th>
            </tr>

            </thead>

            <tbody>

            <?php if (!$plugins): ?>

                <tr>
                    <td colspan="5" class="text-muted">
                        No notification plugins configured
                    </td>
                </tr>

            <?php endif; ?>

            <?php foreach ($plugins as $pl): ?>

                <tr>

                    <td class="smallmono"><?= h($pl['name']) ?></td>

                    <td><?= h($pl['type']) ?></td>

                    <td>
                        <?php if ($pl['active'] === true): ?>
                            <span class="badge bg-success">active</span>
                        <?php elseif ($pl['active'] === false): ?>
                            <span class="badge bg-secondary">inactive</span>
                        <?php else: ?>
                            –
                        <?php endif; ?>
                    </td>

                    <td><?= $pl['profiles'] !== '' ? h($pl['profiles']) : '–' ?></td>

                    <td class="text-end">
                        <span
                            class="d-inline-block"
                            <?php if ($pl['active'] === false): ?>
                                title="Not used by any profile: the test still works, but real alerts will not be sent through it"
                            <?php endif; ?>>
                            <?php
                            actionForm(
                                'notif_test',
                                '🔔 Send test',
                                $pl['active'] === false
                                    ? 'btn btn-outline-secondary btn-sm'
                                    : 'btn btn-outline-primary btn-sm',
                                'Send a generic test notification through ' . $pl['name'] . '?'
                                    . ($pl['active'] === false
                                        ? ' It is not used by any profile yet, so this only checks that the plugin can deliver.'
                                        : ''),
                                ['name' => $pl['name']]
                            );
                            ?>
                        </span>
                    </td>

                </tr>

            <?php endforeach; ?>

            </tbody>

        </table>

    </div>

</div>

</div>

<script>
/* Explain can take a few seconds */
document.getElementById('explainForm').addEventListener('submit', function () {
    var btn = document.getElementById('explainBtn');
    btn.disabled = true;
    btn.textContent = 'Running…';
});
</script>

</body>
</html>
