<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

/* author/name, e.g. crowdsecurity/ssh-bf */
const NAME_RE = '~^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$~';

/* Simulation settings file (config_paths.simulation_path) */
const SIMULATION_FILE = '/etc/crowdsec/simulation.yaml';

/* cscli sub-command => [plural label, singular label, icon, example name] */
const HUB_TYPES = [
    'scenarios'     => ['Scenarios',     'Scenario',     '🧩', 'crowdsecurity/ssh-bf'],
    'collections'   => ['Collections',   'Collection',   '📦', 'crowdsecurity/nginx'],
    'parsers'       => ['Parsers',       'Parser',       '🔍', 'crowdsecurity/nginx-logs'],
    'postoverflows' => ['Postoverflows', 'Postoverflow', '🧱', 'crowdsecurity/rdns'],
];

/* ---------------------------------------------------------
 * Helpers
 * ------------------------------------------------------- */

function runCmd(string $cmd): string
{
    return trim(shell_exec($cmd . ' 2>/dev/null') ?? '');
}

/* Different cscli versions return either a list or {"<type>": [...]} */
function normalizeList(mixed $data, string $type): array
{
    if (is_array($data) && isset($data[$type])) {
        $data = $data[$type];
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

function getHubItems(string $type, bool $all = false): array
{
    $json = runCmd(
        'sudo cscli ' . $type . ' list '
        . ($all ? '-a ' : '')
        . '-o json'
    );

    return normalizeList(json_decode($json, true), $type);
}

function h(mixed $v): string
{
    return htmlspecialchars((string)$v, ENT_QUOTES);
}

/* Reads simulation.yaml: global flag + exclusions */
function readSimulation(): array
{
    $raw = @file_get_contents(SIMULATION_FILE);

    if ($raw === false) {
        return ['readable' => false, 'global' => false, 'exclusions' => []];
    }

    $global = false;
    $excl   = [];
    $inList = false;

    foreach (preg_split('/\R/', $raw) as $line) {

        if (trim($line) === '' || preg_match('/^\s*#/', $line)) {
            continue;
        }

        if (preg_match('/^simulation\s*:\s*(\S+)/i', $line, $m)) {
            $global = in_array(strtolower(trim($m[1], '"\'')), ['on', 'true', 'yes', '1'], true);
            $inList = false;
            continue;
        }

        if (preg_match('/^exclusions\s*:/i', $line)) {
            $inList = true;
            continue;
        }

        if ($inList && preg_match('/^\s*-\s*["\']?([^"\'\s#]+)/', $line, $m)) {
            $excl[] = $m[1];
            continue;
        }

        if ($inList && !preg_match('/^\s/', $line)) {
            $inList = false;
        }
    }

    return ['readable' => true, 'global' => $global, 'exclusions' => $excl];
}

/* With global simulation ON the exclusions run live, otherwise they are simulated */
function isSimulated(string $name, array $sim): bool
{
    $listed = in_array($name, $sim['exclusions'], true);

    return $sim['global'] ? !$listed : $listed;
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
    bool $disabled = false,
    bool $forceable = false
): void {
    ?>
    <form
        method="post"
        class="m-0"
        <?php if ($confirm !== ''): ?>
        data-confirm="<?= h($confirm) ?>"
        <?php endif; ?>>

        <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
        <input type="hidden" name="action" value="<?= h($action) ?>">
        <input type="hidden" name="type" value="<?= h($GLOBALS['type'] ?? 'scenarios') ?>">
        <?php if ($name !== ''): ?>
            <input type="hidden" name="name" value="<?= h($name) ?>">
        <?php endif; ?>
        <?php if ($forceable): ?>
            <input type="hidden" name="force" value="0">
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

/* Active hub item type (scenarios, collections, parsers, postoverflows) */
$type = (string)($_POST['type'] ?? $_GET['type'] ?? 'scenarios');

if (!isset(HUB_TYPES[$type])) {
    $type = 'scenarios';
}

[$typeLabel, $typeSingular, $typeIcon, $typeExample] = HUB_TYPES[$type];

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
            $error = 'Invalid name (expected format: author/name).';
        } else {
            $cmd = 'sudo cscli ' . $type . ' ' . $action . ' ' . escapeshellarg($name);

            if ($action === 'remove' && !empty($_POST['force'])) {
                $cmd .= ' --force';
            }
        }

    } elseif (in_array($action, ['sim_enable', 'sim_disable'], true)) {

        if ($type !== 'scenarios') {
            $error = 'Simulation mode only applies to scenarios.';
        } elseif (!preg_match(NAME_RE, $name)) {
            $error = 'Invalid name (expected format: author/name).';
        } else {
            $cmd = 'sudo cscli simulation '
                 . ($action === 'sim_enable' ? 'enable' : 'disable')
                 . ' ' . escapeshellarg($name);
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

    header('Location: hub.php?type=' . $type);
    exit;
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

/* ---------------------------------------------------------
 * Data
 * ------------------------------------------------------- */

$sim       = $type === 'scenarios' ? readSimulation() : null;
$installed = getHubItems($type);
$allHub    = getHubItems($type, true);
$localItems = count(array_filter(
    $installed,
    fn($s) => str_starts_with(
        (string)($s['name'] ?? ''),
        'local/'
    )
));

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

<title>CrowdSec Hub</title>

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

<?php require __DIR__ . '/nav.php'; renderSidebar('hub'); ?>

<h1 class="mb-4">
<?= pageIcon('hub') ?>CrowdSec Hub
</h1>


<ul class="nav nav-pills mb-4">

<?php foreach (HUB_TYPES as $key => [$label, , $icon]): ?>

    <li class="nav-item">
        <a
            class="nav-link <?= $key === $type ? 'active' : '' ?>"
            href="hub.php?type=<?= h($key) ?>">
            <?= $icon ?> <?= h($label) ?>
        </a>
    </li>

<?php endforeach; ?>

</ul>

<?php if ($flash): ?>

<div class="alert alert-<?= h($flash['type']) ?> flash">
    <?= h($flash['text']) ?>
</div>

<?php endif; ?>

<?php if ($type === 'scenarios' && $sim): ?>

    <?php if (!$sim['readable']): ?>

        <div class="text-muted small mb-3">
            Simulation status unknown: <?= h(SIMULATION_FILE) ?> is not readable.
        </div>

    <?php elseif ($sim['global']): ?>

        <div class="alert alert-warning">
            Global simulation mode is ON: scenarios only log alerts and do not ban,
            except the ones listed as exclusions (those run live).
        </div>

    <?php endif; ?>

<?php endif; ?>

<div class="row mb-4 align-items-stretch">

    <div class="col-md-3">

        <div class="card bg-success text-white h-100">

            <div class="card-body text-center d-flex flex-column justify-content-center">

                <h2><?= count($installed) ?></h2>

                <div>Active <?= h($typeLabel) ?> <?= h($typeIcon) ?></div>

                <div class="small mt-1">
                    <?= $localItems ?> local
                </div>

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
        Install <?= h($typeSingular) ?>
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
                        placeholder="author/name (e.g. <?= h($typeExample) ?>)"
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

<div class="card-header d-flex align-items-center gap-3">

<form class="flex-grow-1 m-0">

<input type="hidden" name="type" value="<?= h($type) ?>">

<input
class="form-control"
name="search"
placeholder="Search..."
value="<?= h($search) ?>">

</form>

<div
    class="form-check form-switch m-0 text-nowrap"
    title="Adds --force to Remove: also removes items that other items depend on and files that were modified. Resets on every page load.">

    <input class="form-check-input" type="checkbox" role="switch" id="forceRemove">

    <label class="form-check-label" for="forceRemove" id="forceRemoveLabel">
        Force remove
    </label>

</div>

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
    <td colspan="5" class="text-muted">No <?= h(strtolower($typeLabel)) ?> found</td>
</tr>

<?php endif; ?>

<?php foreach ($rows as $row):

    $name      = (string)($row['name'] ?? '');
    $status    = (string)($row['status'] ?? '');
    $hasUpdate = str_contains($status, 'update-available');
    $isLocal   = str_contains($status, 'local');

    $localVer  = (string)($row['local_version'] ?? $row['version'] ?? '');
    $hubVer    = (string)($row['version'] ?? '');

    // collections: what is inside (if cscli reports it)
    $contains = [];
    $children = [];

    foreach (['collections', 'parsers', 'scenarios', 'postoverflows'] as $k) {
        if ($type === 'collections' && isset($row[$k]) && is_array($row[$k]) && $row[$k]) {
            $contains[] = count($row[$k]) . ' ' . $k;
            $children[] = $k . ': ' . implode(', ', array_map('strval', $row[$k]));
        }
    }

    $simulated = $sim && isSimulated($name, $sim);

    $removeConfirm = 'Remove ' . $name . '?'
        . ($type === 'parsers'
            ? ' Parsers are needed to read logs, removing one can stop detection for that service.'
            : '');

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
    <?php if ($simulated): ?>
        <span class="badge bg-info text-dark me-1"
              title="Simulation mode: alerts are logged, nothing is banned">simulation</span>
    <?php endif; ?>
</td>

<td>
    <?= h($row['description'] ?? '') ?>
    <?php if ($contains): ?>
        <div class="small text-muted" title="<?= h(implode("\n", $children)) ?>">
            <?= h(implode(' · ', $contains)) ?>
        </div>
    <?php endif; ?>
</td>

<td>

    <div class="d-flex gap-1 justify-content-end">

        <?php
        if ($type === 'scenarios') {

            if ($simulated) {
                actionForm(
                    'sim_disable',
                    'Go live',
                    'btn btn-outline-secondary btn-sm',
                    'Switch ' . $name . ' back to live mode? It will ban again.',
                    $name
                );
            } else {
                actionForm(
                    'sim_enable',
                    'Simulate',
                    'btn btn-outline-warning btn-sm',
                    'Put ' . $name . ' in simulation mode? It will only log alerts and will not ban.',
                    $name
                );
            }
        }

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
            $removeConfirm,
            $name,
            $isLocal,
            true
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
/* Confirmation for every action form; "Force remove" is added to Remove forms */
(function () {

    var cb    = document.getElementById('forceRemove');
    var label = document.getElementById('forceRemoveLabel');

    if (cb) {
        cb.addEventListener('change', function () {
            label.classList.toggle('text-danger', cb.checked);
            label.classList.toggle('fw-bold', cb.checked);
        });
    }

    document.addEventListener('submit', function (e) {

        var f   = e.target;
        var msg = f.getAttribute('data-confirm');

        if (!msg) {
            return;
        }

        var force    = f.querySelector('input[name="force"]');
        var useForce = !!(force && cb && cb.checked);

        if (useForce) {
            msg += '\n\nFORCE is ON: the item is removed even if other items depend on it '
                 + 'or its files were modified (cscli --force).';
        }

        if (!confirm(msg)) {
            e.preventDefault();
            return;
        }

        if (force) {
            force.value = useForce ? '1' : '0';
        }
    });

})();
</script>

</body>
</html>
