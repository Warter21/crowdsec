<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

/* author/name, e.g. crowdsecurity/ssh-bf */
const NAME_RE = '~^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$~';

/* ---------------------------------------------------------
 * Helpers
 * ------------------------------------------------------- */

function runCmd(string $cmd): string
{
    return trim(shell_exec($cmd . ' 2>/dev/null') ?? '');
}

/* Different cscli versions return either a list or {"scenarios": [...]} */
function normalizeList(mixed $data): array
{
    if (is_array($data) && isset($data['scenarios'])) {
        $data = $data['scenarios'];
    }

    if (!is_array($data)) {
        return [];
    }

    $out = [];

    foreach ($data as $key => $item) {

        if (!is_array($item)) {
            continue;
        }

        if (!isset($item['name']) && is_string($key)) {
            $item['name'] = $key;
        }

        $out[] = $item;
    }

    usort(
        $out,
        fn($a, $b) => strcmp($a['name'] ?? '', $b['name'] ?? '')
    );

    return $out;
}

function getScenarios(bool $all = false): array
{
    $json = runCmd(
        'sudo cscli scenarios list '
        . ($all ? '-a ' : '')
        . '-o json'
    );

    return normalizeList(json_decode($json, true));
}

function h(mixed $v): string
{
    return htmlspecialchars((string)$v, ENT_QUOTES);
}

function statusBadges(string $status): string
{
    $map = [
        'enabled'          => ['success',        'enabled'],
        'update-available' => ['warning text-dark', 'update available'],
        'local'            => ['secondary',      'local'],
        'tainted'          => ['danger',         'tainted'],
        'disabled'         => ['secondary',      'disabled'],
        'error'            => ['danger',         'error'],
    ];

    $html = '';

    foreach (array_filter(array_map('trim', explode(',', $status))) as $part) {

        [$class, $label] = $map[$part] ?? ['secondary', $part];

        $html .= '<span class="badge bg-' . $class . ' me-1">'
              . h($label)
              . '</span>';
    }

    return $html;
}

/* One small POST form (button) with CSRF token */
function actionForm(
    string $action,
    string $label,
    string $class,
    string $confirm = '',
    string $name = '',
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
        <?php if ($name !== ''): ?>
            <input type="hidden" name="name" value="<?= h($name) ?>">
        <?php endif; ?>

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

    set_time_limit(120);

    $token  = (string)($_POST['csrf'] ?? '');
    $action = (string)($_POST['action'] ?? '');
    $name   = trim((string)($_POST['name'] ?? ''));

    $simple = [
        'hub_update'  => 'sudo cscli hub update',
        'hub_upgrade' => 'sudo cscli hub upgrade',
        'reload'      => 'sudo systemctl reload crowdsec',
    ];

    $cmd   = null;
    $error = null;

    if (!hash_equals($_SESSION['csrf'], $token)) {

        $error = 'Invalid request.';

    } elseif (isset($simple[$action])) {

        $cmd = $simple[$action];

    } elseif (in_array($action, ['install', 'upgrade', 'remove'], true)) {

        if (!preg_match(NAME_RE, $name)) {
            $error = 'Invalid scenario name (expected format: author/name).';
        } else {
            $cmd = 'sudo cscli scenarios ' . $action . ' ' . escapeshellarg($name);
        }

    } else {

        $error = 'Unknown action.';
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

        $label = str_replace('_', ' ', $action)
               . ($name !== '' && $error === null ? ' ' . $name : '');

        $_SESSION['flash'] = [
            'type' => $code === 0 ? 'success' : 'danger',
            'text' => ucfirst($label)
                . ($code === 0 ? ' OK' : ' failed (exit ' . $code . ')')
                . ($text !== '' ? ":\n" . $text : ''),
        ];
    }

    header('Location: scenarios.php');
    exit;
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

/* ---------------------------------------------------------
 * Data
 * ------------------------------------------------------- */

$installed = getScenarios();
$allHub    = getScenarios(true);

$installedNames = array_column($installed, 'name');

/* installable = in hub but not installed (for autocomplete) */
$available = array_filter(
    $allHub,
    fn($s) => !in_array($s['name'] ?? '', $installedNames, true)
);

$updates = count(
    array_filter(
        $installed,
        fn($s) => str_contains($s['status'] ?? '', 'update-available')
    )
);

$rows = $installed;

$search = trim($_GET['search'] ?? '');

if ($search !== '') {

    $rows = array_filter(
        $rows,
        fn($row) => stripos(json_encode($row), $search) !== false
    );
}

?>

<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Scenarios</title>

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
}

.fill-col form{
    flex:1 1 0;
    display:flex;
}

.fill-col form button{
    flex:1;
}

</style>

</head>

<body>

<div class="container-fluid py-4">

<h1 class="mb-4">
🧩 CrowdSec Scenarios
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

    <a href="scenarios.php" class="btn btn-success active">
        🧩 Scenarios
    </a>

    <a href="allowlists.php" class="btn btn-info">
        ✅ Allowlists
    </a>

    <a href="bouncers.php" class="btn btn-warning">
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

    <div class="col-md-3">

        <div class="card bg-success text-white h-100">

            <div class="card-body text-center">

                <h2><?= count($installed) ?></h2>

                <div>Active Scenarios</div>

                <?php if ($updates > 0): ?>
                    <div class="small mt-1">
                        ⬆ <?= $updates ?> update available
                    </div>
                <?php endif; ?>

            </div>

        </div>

    </div>

    <div class="col-auto d-flex flex-column gap-2 fill-col">

        <?php
        actionForm(
            'hub_update',
            '🔄 Hub Update',
            'btn btn-warning px-4 w-100'
        );

        actionForm(
            'hub_upgrade',
            '⬆ Upgrade All',
            'btn btn-primary px-4 w-100',
            'Upgrade all installed hub items?'
        );
        ?>

    </div>

    <div class="col-auto d-flex flex-column gap-2 fill-col">

        <?php
        actionForm(
            'reload',
            '♻ Reload CrowdSec',
            'btn btn-dark px-4 w-100',
            'Reload CrowdSec to apply the changes?'
        );
        ?>

    </div>

</div>

<div class="card mb-4">

    <div class="card-header">
        Install Scenario
    </div>

    <div class="card-body">

        <form method="post" class="m-0">

            <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
            <input type="hidden" name="action" value="install">

            <div class="row g-2">

                <div class="col-md-9">

                    <input
                        class="form-control smallmono"
                        name="name"
                        list="availableScenarios"
                        placeholder="author/name (e.g. crowdsecurity/ssh-bf)"
                        autocomplete="off"
                        required>

                    <datalist id="availableScenarios">
                        <?php foreach ($available as $s): ?>
                            <option value="<?= h($s['name'] ?? '') ?>">
                                <?= h($s['description'] ?? '') ?>
                            </option>
                        <?php endforeach; ?>
                    </datalist>

                </div>

                <div class="col-md-3">

                    <button class="btn btn-success w-100">
                        Install
                    </button>

                </div>

            </div>

        </form>

    </div>

</div>

<div class="card">

<div class="card-header">

<form>

<input
class="form-control"
name="search"
placeholder="Search..."
value="<?= h($search) ?>">

</form>

</div>

<div class="table-responsive">

<table class="table table-striped table-hover mb-0 align-middle">

<thead>

<tr>

<th>Name</th>
<th>Version</th>
<th>Status</th>
<th>Description</th>
<th></th>

</tr>

</thead>

<tbody>

<?php if (!$rows): ?>

<tr>
    <td colspan="5" class="text-muted">No scenarios found</td>
</tr>

<?php endif; ?>

<?php foreach ($rows as $row):

    $name      = (string)($row['name'] ?? '');
    $status    = (string)($row['status'] ?? '');
    $hasUpdate = str_contains($status, 'update-available');
    $isLocal   = str_contains($status, 'local');

    $localVer  = (string)($row['local_version'] ?? $row['version'] ?? '');
    $hubVer    = (string)($row['version'] ?? '');

?>

<tr>

<td class="smallmono">
    <?= h($name) ?>
</td>

<td>
    <?= h($localVer) ?>
    <?php if ($hasUpdate && $hubVer !== '' && $hubVer !== $localVer): ?>
        <span class="text-muted">→ <?= h($hubVer) ?></span>
    <?php endif; ?>
</td>

<td>
    <?= statusBadges($status) ?>
</td>

<td>
    <?= h($row['description'] ?? '') ?>
</td>

<td>

    <div class="d-flex gap-1 justify-content-end">

        <?php
        actionForm(
            'upgrade',
            'Upgrade',
            'btn btn-primary btn-sm',
            'Upgrade ' . $name . '?',
            $name,
            !$hasUpdate || $isLocal
        );

        actionForm(
            'remove',
            'Remove',
            'btn btn-danger btn-sm',
            'Remove ' . $name . '?',
            $name,
            $isLocal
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

</body>
</html>
