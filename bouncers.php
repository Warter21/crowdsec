<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

const NAME_RE = '~^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$~';

/* A bouncer pulling decisions within this many seconds is "online",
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

function getBouncers(): array
{
    $data = json_decode(runCmd('sudo cscli bouncers list -o json'), true);

    if (is_array($data) && isset($data['bouncers'])) {
        $data = $data['bouncers'];
    }

    if (!is_array($data)) {
        return [];
    }

    $out = [];

    foreach ($data as $key => $b) {

        if (!is_array($b)) {
            continue;
        }

        if (!isset($b['name']) && is_string($key)) {
            $b['name'] = $key;
        }

        if (empty($b['name'])) {
            continue;
        }

        $out[] = $b;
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

            case 'add':
                if (!preg_match(NAME_RE, $name)) {
                    $error = 'Invalid bouncer name (letters, digits, _ . - only).';
                } else {
                    $cmd = 'sudo cscli bouncers add ' . escapeshellarg($name);
                }
                break;

            case 'delete':
                if (!preg_match(NAME_RE, $name)) {
                    $error = 'Invalid bouncer name.';
                } else {
                    $cmd = 'sudo cscli bouncers delete ' . escapeshellarg($name);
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

                    $cmd = 'sudo cscli bouncers prune --duration '
                         . escapeshellarg($duration)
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

    header('Location: bouncers.php');
    exit;
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

/* ---------------------------------------------------------
 * Data
 * ------------------------------------------------------- */

$bouncers = getBouncers();
$now      = time();

$online  = 0;
$delayed = 0;
$offline = 0;

foreach ($bouncers as $i => $b) {

    $ts = toTs($b['last_pull'] ?? $b['lastpull'] ?? null);

    if (!empty($b['revoked'])) {
        $status = 'revoked';
    } elseif ($ts === null) {
        $status = 'never';
    } elseif ($now - $ts <= ONLINE_SEC) {
        $status = 'online';
    } elseif ($now - $ts <= STALE_SEC) {
        $status = 'delayed';
    } else {
        $status = 'offline';
    }

    $bouncers[$i]['_ts']     = $ts;
    $bouncers[$i]['_status'] = $status;

    if ($status === 'online') {
        $online++;
    } elseif ($status === 'delayed') {
        $delayed++;
    } else {
        $offline++;
    }
}

/* card colour = health of the whole set */
if (!$bouncers) {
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
    'never'   => ['secondary',         'never pulled'],
    'revoked' => ['dark',              'revoked'],
];

?>

<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Bouncers</title>

<script>
(function () {
    var t = null;
    try { t = localStorage.getItem('theme'); } catch (e) {}
    if (!t) {
        t = (window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches)
            ? 'dark' : 'light';
    }
    document.documentElement.setAttribute('data-bs-theme', t);
})();
</script>

<link
href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"
rel="stylesheet">

<style>

body{
    background:#f5f6f8;
}

[data-bs-theme="dark"] body{
    background:#161a1d;
}

.theme-toggle{
    position:absolute;
    top:1rem;
    right:1rem;
    z-index:1030;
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

<h1 class="mb-4">
🔌 CrowdSec Bouncers
</h1>

<div class="btn-group mb-4">

    <a href="index.php" class="btn btn-dark">
        📊 Dashboard
    </a>

    <a href="alerts.php" class="btn btn-danger">
        🚨 Alerts
    </a>

    <a href="decisions.php" class="btn btn-primary">
        🛡 Decisions
    </a>

    <a href="scenarios.php" class="btn btn-success">
        🧩 Scenarios
    </a>

    <a href="allowlists.php" class="btn btn-info">
        ✅ Allowlists
    </a>

    <a href="bouncers.php" class="btn btn-warning active">
        🔌 Bouncers
    </a>

</div>

<button
    type="button"
    id="themeToggle"
    class="btn btn-outline-secondary theme-toggle"
    title="Toggle dark / light mode">
    🌙
</button>

<script>
(function () {
    var btn  = document.getElementById('themeToggle');
    var root = document.documentElement;

    function render() {
        btn.textContent =
            root.getAttribute('data-bs-theme') === 'dark' ? '☀️' : '🌙';
    }

    btn.addEventListener('click', function () {
        var t = root.getAttribute('data-bs-theme') === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-bs-theme', t);
        try { localStorage.setItem('theme', t); } catch (e) {}
        render();
    });

    render();
})();
</script>

<?php if ($flash): ?>

<div class="alert alert-<?= h($flash['type']) ?> flash">
    <?= h($flash['text']) ?>
</div>

<?php endif; ?>

<div class="row mb-4 align-items-stretch">

    <div class="col-md-3 mb-3 mb-md-0">

        <div class="card <?= $cardClass ?> h-100">

            <div class="card-body text-center">

                <h2><?= count($bouncers) ?></h2>

                <div>Bouncers 🔌</div>

                <div class="small mt-1">
                    <?= $online ?> online<?php if ($delayed): ?>
                        · <?= $delayed ?> delayed<?php endif; ?><?php if ($offline): ?>
                        · <?= $offline ?> not responding<?php endif; ?>
                </div>

            </div>

        </div>

    </div>

    <div class="col-md-5 mb-3 mb-md-0">

        <div class="card h-100">

            <div class="card-header">
                ➕ Add Bouncer
            </div>

            <div class="card-body">

                <form method="post" class="m-0">

                    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
                    <input type="hidden" name="action" value="add">

                    <div class="row g-2">

                        <div class="col-md-8">
                            <input
                                class="form-control smallmono"
                                name="name"
                                placeholder="bouncer name"
                                maxlength="64"
                                autocomplete="off"
                                required>
                        </div>

                        <div class="col-md-4">
                            <button class="btn btn-success w-100">
                                Add
                            </button>
                        </div>

                    </div>

                    <div class="form-text">
                        The API key is shown only once after adding.
                    </div>

                </form>

            </div>

        </div>

    </div>

    <div class="col-md-4">

        <div class="card h-100">

            <div class="card-header">
                🧹 Prune Inactive
            </div>

            <div class="card-body">

                <form
                    method="post"
                    class="m-0"
                    onsubmit="return confirm('Delete every bouncer that has not pulled decisions for ' + this.amount.value + ' ' + this.unit.options[this.unit.selectedIndex].text + '? This cannot be undone.');">

                    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
                    <input type="hidden" name="action" value="prune">

                    <div class="row g-2">

                        <div class="col-4">
                            <input
                                class="form-control"
                                type="number"
                                name="amount"
                                min="1"
                                value="30"
                                required>
                        </div>

                        <div class="col-4">
                            <select class="form-select" name="unit">
                                <option value="m">minutes</option>
                                <option value="h">hours</option>
                                <option value="d" selected>days</option>
                            </select>
                        </div>

                        <div class="col-4">
                            <button class="btn btn-danger w-100">
                                Prune
                            </button>
                        </div>

                    </div>

                    <div class="form-text">
                        Removes bouncers with no pull for that long.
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
<th>Type</th>
<th>Version</th>
<th>IP</th>
<th>Auth</th>
<th>Last Pull</th>
<th>Created</th>
<th></th>
</tr>

</thead>

<tbody>

<?php if (!$bouncers): ?>

<tr>
    <td colspan="9" class="text-muted">No bouncers registered</td>
</tr>

<?php endif; ?>

<?php foreach ($bouncers as $b):

    $name   = (string)$b['name'];
    $status = $b['_status'];
    $ts     = $b['_ts'];

    [$class, $label] = $badges[$status];

    $created = toTs($b['created_at'] ?? null);

    $confirm = 'Delete bouncer ' . $name . '?'
             . ($status === 'online'
                 ? ' It is currently active, so blocking on that host will stop until it is re-registered.'
                 : '');

?>

<tr>

<td>
    <span class="badge bg-<?= $class ?>"><?= h($label) ?></span>
</td>

<td class="smallmono"><?= h($name) ?></td>

<td><?= h($b['type'] ?? '') ?></td>

<td><?= h($b['version'] ?? '') ?></td>

<td class="smallmono"><?= h($b['ip_address'] ?? $b['ip'] ?? '') ?></td>

<td><?= h($b['auth_type'] ?? '') ?></td>

<td>
    <?php if ($ts): ?>
        <span title="<?= h(fmtTime($ts)) ?>"><?= h(ago($now - $ts)) ?></span>
    <?php else: ?>
        –
    <?php endif; ?>
</td>

<td><?= h(fmtTime($created)) ?></td>

<td class="text-end">
    <?php
    actionForm(
        'delete',
        'Delete',
        'btn btn-danger btn-sm',
        $confirm,
        ['name' => $name]
    );
    ?>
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
   or while a message (e.g. a new API key) is on screen. */
setInterval(function () {

    if (document.querySelector('.flash')) {
        return;
    }

    var a = document.activeElement;

    if (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) {
        return;
    }

    var filled = Array.prototype.some.call(
        document.querySelectorAll('input[name="name"]:not([type="hidden"])'),
        function (i) { return i.value !== ''; }
    );

    if (!filled) {
        location.reload();
    }

}, 30000);
</script>

</body>
</html>
