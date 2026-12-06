<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

const NAME_RE = '~^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$~';

/* A machine with a heartbeat within this many seconds is "online",
   within STALE_SEC it is "delayed", anything older is "offline". */
const ONLINE_SEC = 300;
const STALE_SEC  = 3600;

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

/* Unix timestamp or null (empty / zero dates) */
function toTs(mixed $v): ?int
{
    if (!$v) {
        return null;
    }

    $t = strtotime((string)$v);

    return ($t === false || $t <= 86400 * 365) ? null : $t;
}

function fmtTime(?int $ts): string
{
    return $ts ? date('Y-m-d H:i:s', $ts) : '–';
}

function ago(int $sec): string
{
    $sec = max(0, $sec);

    if ($sec < 60) {
        return $sec . 's ago';
    }

    if ($sec < 3600) {
        return intdiv($sec, 60) . 'm ago';
    }

    if ($sec < 86400) {
        return intdiv($sec, 3600) . 'h ago';
    }

    return intdiv($sec, 86400) . 'd ago';
}

function osLabel(array $m): string
{
    $os = $m['os'] ?? null;

    if (is_array($os)) {
        return trim(($os['name'] ?? '') . ' ' . ($os['version'] ?? ''));
    }

    if (is_string($os) && $os !== '') {
        return $os;
    }

    return trim(
        ($m['osname'] ?? $m['osName'] ?? '')
        . ' '
        . ($m['osversion'] ?? $m['osVersion'] ?? '')
    );
}

/* cscli versions name the fields differently: normalize */
function normalizeMachine(array $m): ?array
{
    $name = (string)($m['machineId'] ?? $m['machine_id'] ?? $m['name'] ?? '');

    if ($name === '') {
        return null;
    }

    $validated = $m['isValidated'] ?? $m['is_validated'] ?? $m['validated'] ?? true;

    return [
        'name'      => $name,
        'ip'        => (string)($m['ipAddress'] ?? $m['ip_address'] ?? $m['ip'] ?? ''),
        'version'   => (string)($m['version'] ?? ''),
        'os'        => osLabel($m),
        'auth'      => (string)($m['auth_type'] ?? ''),
        'validated' => (bool)$validated,
        'heartbeat' => toTs($m['last_heartbeat'] ?? $m['lastHeartbeat'] ?? null),
        'push'      => toTs($m['last_push'] ?? $m['lastPush'] ?? null),
        'created'   => toTs($m['created_at'] ?? $m['createdAt'] ?? null),
    ];
}

function getMachines(): array
{
    $data = json_decode(runCmd('sudo cscli machines list -o json'), true);

    if (is_array($data) && isset($data['machines'])) {
        $data = $data['machines'];
    }

    if (!is_array($data)) {
        return [];
    }

    $out = [];

    foreach ($data as $m) {

        if (!is_array($m)) {
            continue;
        }

        $n = normalizeMachine($m);

        if ($n !== null) {
            $out[] = $n;
        }
    }

    usort($out, fn($x, $y) => strcmp($x['name'], $y['name']));

    return $out;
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

    set_time_limit(60);

    $token  = (string)($_POST['csrf'] ?? '');
    $action = (string)($_POST['action'] ?? '');
    $name   = trim((string)($_POST['name'] ?? ''));

    $cmd   = null;
    $error = null;

    if (!hash_equals($_SESSION['csrf'], $token)) {

        $error = 'Invalid request.';

    } else {

        switch ($action) {

            case 'validate':
            case 'delete':
                if (!preg_match(NAME_RE, $name)) {
                    $error = 'Invalid machine name.';
                } else {
                    $cmd = 'sudo cscli machines ' . $action . ' ' . escapeshellarg($name);
                }
                break;

            case 'prune':
                $amount = (string)($_POST['amount'] ?? '');
                $unit   = (string)($_POST['unit'] ?? 'h');

                if (!ctype_digit($amount) || (int)$amount < 1 || (int)$amount > 100000) {
                    $error = 'Invalid duration.';
                } elseif (!in_array($unit, ['m', 'h', 'd'], true)) {
                    $error = 'Invalid duration unit.';
                } else {
                    // cscli parses a Go duration: no "d" unit, so days -> hours
                    $duration = $unit === 'd'
                        ? ((int)$amount * 24) . 'h'
                        : (int)$amount . $unit;

                    $cmd = 'sudo cscli machines prune --duration '
                         . escapeshellarg($duration)
                         . (!empty($_POST['not_validated']) ? ' --not-validated-only' : '')
                         . ' --force';

                    $name = '';
                }
                break;

            default:
                $error = 'Unknown action.';
        }
    }

    if ($error !== null) {

        $_SESSION['flash'] = ['type' => 'danger', 'text' => $error];

    } else {

        $output = [];
        $code   = 0;

        exec($cmd . ' 2>&1', $output, $code);

        $text = preg_replace(
            '/\e\[[0-9;]*m/',
            '',
            trim(implode("\n", $output))
        );

        $label = ucfirst($action) . ($name !== '' ? ' ' . $name : '');

        $_SESSION['flash'] = [
            'type' => $code === 0 ? 'success' : 'danger',
            'text' => $label
                . ($code === 0 ? ' OK' : ' failed (exit ' . $code . ')')
                . ($text !== '' ? ":\n" . $text : ''),
        ];
    }

    header('Location: machines.php');
    exit;
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

/* ---------------------------------------------------------
 * Data
 * ------------------------------------------------------- */

$machines = getMachines();
$now      = time();

$online  = 0;
$delayed = 0;
$offline = 0;

foreach ($machines as $i => $m) {

    $ts = $m['heartbeat'] ?? $m['push'];

    if (!$m['validated']) {
        $status = 'pending';
    } elseif ($ts === null) {
        $status = 'never';
    } elseif ($now - $ts <= ONLINE_SEC) {
        $status = 'online';
    } elseif ($now - $ts <= STALE_SEC) {
        $status = 'delayed';
    } else {
        $status = 'offline';
    }

    $machines[$i]['_ts']     = $ts;
    $machines[$i]['_status'] = $status;

    if ($status === 'online') {
        $online++;
    } elseif ($status === 'delayed' || $status === 'pending') {
        $delayed++;
    } else {
        $offline++;
    }
}

/* card colour = health of the whole set */
if (!$machines) {
    $cardClass = 'bg-secondary text-white';
} elseif ($offline > 0) {
    $cardClass = 'bg-danger text-white';
} elseif ($delayed > 0) {
    $cardClass = 'bg-warning text-dark';
} else {
    $cardClass = 'bg-success text-white';
}

$badges = [
    'online'  => ['success',           'online'],
    'delayed' => ['warning text-dark', 'delayed'],
    'offline' => ['danger',            'offline'],
    'never'   => ['secondary',         'no heartbeat'],
    'pending' => ['warning text-dark', 'not validated'],
];

?>

<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Machines</title>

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

</style>

</head>

<body>

<div class="container-fluid py-4">

<?php require __DIR__ . '/nav.php'; renderSidebar('machines'); ?>

<h1 class="mb-4">
<?= pageIcon('machines') ?>CrowdSec Machines
</h1>


<?php if ($flash): ?>

<div class="alert alert-<?= h($flash['type']) ?> flash">
    <?= h($flash['text']) ?>
</div>

<?php endif; ?>

<div class="row mb-4 align-items-stretch">

    <div class="col-md-3 mb-3 mb-md-0">

        <div class="card <?= $cardClass ?> h-100">

            <div class="card-body text-center d-flex flex-column justify-content-center">

                <h2><?= count($machines) ?></h2>

                <div>Machines 🖥</div>

                <div class="small mt-1">
                    <?= $online ?> online<?php if ($delayed): ?>
                        · <?= $delayed ?> delayed / pending<?php endif; ?><?php if ($offline): ?>
                        · <?= $offline ?> not responding<?php endif; ?>
                </div>

            </div>

        </div>

    </div>

    <div class="col-md-9">

        <div class="card h-100">

            <div class="card-header">
                🧹 Prune Inactive
            </div>

            <div class="card-body">

                <form
                    method="post"
                    class="m-0"
                    onsubmit="return confirm('Delete every machine with no heartbeat for ' + this.amount.value + ' ' + this.unit.options[this.unit.selectedIndex].text + (this.not_validated.checked ? ' (only machines that are not validated)' : '') + '? This cannot be undone.');">

                    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
                    <input type="hidden" name="action" value="prune">

                    <div class="row g-2 align-items-center">

                        <div class="col-md-2 col-4">
                            <input
                                class="form-control"
                                type="number"
                                name="amount"
                                min="1"
                                value="30"
                                required>
                        </div>

                        <div class="col-md-2 col-4">
                            <select class="form-select" name="unit">
                                <option value="m">minutes</option>
                                <option value="h">hours</option>
                                <option value="d" selected>days</option>
                            </select>
                        </div>

                        <div class="col-md-5 col-12">
                            <div class="form-check">
                                <input
                                    class="form-check-input"
                                    type="checkbox"
                                    name="not_validated"
                                    value="1"
                                    id="notValidated">
                                <label class="form-check-label" for="notValidated">
                                    only machines that are not validated
                                </label>
                            </div>
                        </div>

                        <div class="col-md-3 col-4">
                            <button class="btn btn-danger w-100">
                                Prune
                            </button>
                        </div>

                    </div>

                    <div class="form-text">
                        Removes machines with no heartbeat for that long.
                    </div>

                </form>

            </div>

        </div>

    </div>

</div>

<div class="card">

<div class="table-responsive">

<table class="table table-striped table-hover mb-0 align-middle">

<thead>

<tr>
<th>Status</th>
<th>Name</th>
<th>IP</th>
<th>Version</th>
<th>OS</th>
<th>Auth</th>
<th>Last Heartbeat</th>
<th>Last Push</th>
<th>Created</th>
<th></th>
</tr>

</thead>

<tbody>

<?php if (!$machines): ?>

<tr>
    <td colspan="10" class="text-muted">No machines registered</td>
</tr>

<?php endif; ?>

<?php foreach ($machines as $m):

    $name   = $m['name'];
    $status = $m['_status'];
    $ts     = $m['_ts'];

    [$class, $label] = $badges[$status];

    $isLocal = in_array($m['ip'], ['127.0.0.1', '::1', 'localhost'], true);

    $confirm = 'Delete machine ' . $name . '?'
             . ($isLocal && $status === 'online'
                 ? ' This looks like the local log processor: CrowdSec on this host will stop working until it is registered again.'
                 : '');

?>

<tr>

<td>
    <span class="badge bg-<?= $class ?>"><?= h($label) ?></span>
</td>

<td class="smallmono"><?= h($name) ?></td>

<td class="smallmono"><?= h($m['ip']) ?></td>

<td><?= h($m['version']) ?></td>

<td><?= h($m['os']) ?></td>

<td><?= h($m['auth']) ?></td>

<td>
    <?php if ($ts): ?>
        <span title="<?= h(fmtTime($ts)) ?>"><?= h(ago($now - $ts)) ?></span>
    <?php else: ?>
        –
    <?php endif; ?>
</td>

<td>
    <?php if ($m['push']): ?>
        <span title="<?= h(fmtTime($m['push'])) ?>"><?= h(ago($now - $m['push'])) ?></span>
    <?php else: ?>
        –
    <?php endif; ?>
</td>

<td><?= h(fmtTime($m['created'])) ?></td>

<td>
    <div class="d-flex gap-1 justify-content-end">
        <?php
        if (!$m['validated']) {
            actionForm(
                'validate',
                'Validate',
                'btn btn-success btn-sm',
                'Validate machine ' . $name . '?',
                ['name' => $name]
            );
        }

        actionForm(
            'delete',
            'Delete',
            'btn btn-danger btn-sm',
            $confirm,
            ['name' => $name]
        );
        ?>
    </div>
</td>

</tr>

<?php endforeach; ?>

</tbody>

</table>

</div>

</div>

</div>

<script>
/* Keep the status fresh, but never while a form is being used
   or while a message is on screen. */
setInterval(function () {

    if (document.querySelector('.flash')) {
        return;
    }

    var a = document.activeElement;

    if (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) {
        return;
    }

    location.reload();

}, 30000);
</script>

</body>
</html>
