<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

function runCmd(string $cmd): string
{
    return trim(shell_exec($cmd . ' 2>/dev/null') ?? '');
}

function getAlerts(): array
{
    $json = runCmd(
        'sudo cscli alerts list -l 0 -o json'
    );

    $data = json_decode(
        $json,
        true
    );

    return is_array($data)
        ? $data
        : [];
}

/* ---------------------------------------------------------
 * Actions: Flush / Delete (POST + CSRF only)
 * ------------------------------------------------------- */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token  = $_POST['csrf'] ?? '';
    $action = $_POST['action'] ?? '';

    $commands = [
        'flush'  => 'sudo cscli alerts flush',
        'delete' => 'sudo cscli alerts delete --all',
    ];

    if (
        !hash_equals($_SESSION['csrf'], (string)$token)
        || !isset($commands[$action])
    ) {
        $_SESSION['flash'] = [
            'type' => 'danger',
            'text' => 'Invalid request.',
        ];
    } else {

        $output = [];
        $code   = 0;

        exec($commands[$action] . ' 2>&1', $output, $code);

        $_SESSION['flash'] = [
            'type' => $code === 0 ? 'success' : 'danger',
            'text' => ucfirst($action)
                . ($code === 0 ? ' OK' : ' failed (exit ' . $code . ')')
                . ($output ? ': ' . trim(implode("\n", $output)) : ''),
        ];
    }

    header('Location: alerts.php');
    exit;
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

$rows = getAlerts();

$manualAlerts = count(array_filter(
    $rows,
    fn($row) => ($row['scenario'] ?? '') === 'manual'
));

$trendDays = (int)($_GET['trend'] ?? 1);

if (!in_array($trendDays, [1, 7, 30], true)) {
    $trendDays = 1;
}

$trendBuckets = [];

if ($trendDays === 1) {

    $trendBuckets = array_fill(0, 24, 0);

    foreach ($rows as $row) {

        if (empty($row['created_at'])) {
            continue;
        }

        $age = time() - strtotime($row['created_at']);

        if ($age < 86400) {

            $bucket = 23 - floor($age / 3600);

            if ($bucket >= 0 && $bucket < 24) {
                $trendBuckets[$bucket]++;
            }
        }
    }

} else {

    $trendBuckets = array_fill(0, $trendDays, 0);

    foreach ($rows as $row) {

        if (empty($row['created_at'])) {
            continue;
        }

        $ageDays = floor(
            (time() - strtotime($row['created_at'])) / 86400
        );

        if ($ageDays < $trendDays) {

            $bucket = ($trendDays - 1) - $ageDays;

            if ($bucket >= 0) {
                $trendBuckets[$bucket]++;
            }
        }
    }
}

$trendMax = max(1, max($trendBuckets));

$search = trim($_GET['search'] ?? '');

if ($search !== '') {

    $rows = array_filter(
        $rows,
        fn($row) =>
            stripos(
                json_encode($row),
                $search
            ) !== false
    );
}

?>

<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Alerts</title>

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

<meta http-equiv="refresh" content="60">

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
}

</style>

</head>

<body>

<div class="container-fluid py-4">

<?php require __DIR__ . '/nav.php'; renderSidebar('alerts'); ?>

<h1 class="mb-4">
<?= pageIcon('alerts') ?>CrowdSec Alerts
</h1>


<?php if ($flash): ?>

<div class="alert alert-<?= htmlspecialchars($flash['type']) ?> flash">
    <?= htmlspecialchars($flash['text']) ?>
</div>

<?php endif; ?>

<div class="row mb-4 align-items-stretch">

<div class="col-md-3">

    <div class="card bg-warning text-dark h-100">

        <div class="card-body py-2">

            <div class="fw-bold mb-2">
                📈 Alert Trend
            </div>

            <div class="d-flex d-flex align-items-start">

                <div class="flex-grow-1 mt-1">

                    <svg
                        width="240"
                        height="60"
                        viewBox="0 0 240 60"
                        style="max-width:100%;height:auto"
                        fill="currentColor">

                        <?php
                        $count = count($trendBuckets);
                        $graphWidth = match ($trendDays) {
                            1  => 200,
                            7  => 230,
                            30 => 220,
                        };
                        $barWidth = max(
                            2,
                            floor($graphWidth / max(1, $count))
                        );

                        foreach ($trendBuckets as $i => $value):

                            $h = max(
                                2,
                                round(
                                    ($value / $trendMax) * 55
                                )
                            );
                        ?>

                        <rect
                            x="<?= $i * ($barWidth + 2) ?>"
                            y="<?= 60 - $h ?>"
                            width="<?= $barWidth ?>"
                            height="<?= $h ?>"
                            rx="1"
                            opacity=".8"/>

                        <?php endforeach; ?>

                    </svg>

                    <div class="mt-3 small fw-semibold text-center">

                        <?php if ($trendDays === 1): ?>

                            Last 24h: <?= array_sum($trendBuckets) ?> alerts

                        <?php elseif ($trendDays === 7): ?>

                            Last 7d: <?= array_sum($trendBuckets) ?> alerts

                        <?php else: ?>

                            Last 30d: <?= array_sum($trendBuckets) ?> alerts

                        <?php endif; ?>

                    </div>

                </div>

                <div class="ms-3">
                    <div class="btn-group-vertical">

                        <a
                            href="?search=<?= urlencode($search) ?>&trend=1"
                            class="btn btn-sm <?= $trendDays === 1 ? 'btn-dark' : 'btn-outline-dark' ?>">
                            1D
                        </a>

                        <a
                            href="?search=<?= urlencode($search) ?>&trend=7"
                            class="btn btn-sm <?= $trendDays === 7 ? 'btn-dark' : 'btn-outline-dark' ?>">
                            7D
                        </a>

                        <a
                            href="?search=<?= urlencode($search) ?>&trend=30"
                            class="btn btn-sm <?= $trendDays === 30 ? 'btn-dark' : 'btn-outline-dark' ?>">
                            30D
                        </a>

                    </div>

                </div>

            </div>

        </div>

    </div>

</div>

<div class="col-md-3">

<div class="card bg-danger text-white h-100">

<div class="card-body text-center d-flex flex-column justify-content-center">

<h2><?= count($rows) ?></h2>

<div>Active Alerts 🚨</div>

<div class="small mt-1">
    <?= $manualAlerts ?> manual
</div>

</div>

</div>

</div>

<div class="col-auto d-flex flex-column gap-2">

    <form
        method="post"
        class="m-0 flex-fill d-flex"
        onsubmit="return confirm('Flush alerts? (cscli alerts flush: removes alerts by the default max-age / max-items limits)');">

        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="action" value="flush">

        <button type="submit" class="btn btn-warning px-4 flex-fill">
            🧹 Flush
        </button>

    </form>

    <form
        method="post"
        class="m-0 flex-fill d-flex"
        onsubmit="return confirm('DELETE ALL alerts? This cannot be undone.');">

        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="action" value="delete">

        <button type="submit" class="btn btn-dark px-4 flex-fill">
            🗑 Delete
        </button>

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
value="<?= htmlspecialchars($search) ?>">

</form>

</div>

<div class="table-responsive">

<table class="table table-striped table-hover mb-0">

<thead>

<tr>

<th>ID</th>
<th>IP / Range</th>
<th>Scope</th>
<th>Scenario</th>
<th>Events</th>
<th>Message</th>

</tr>

</thead>

<tbody>

<?php foreach($rows as $row): ?>

<tr>

<td>

<?= htmlspecialchars(
    $row['id']
    ?? ''
) ?>

</td>

<td class="smallmono">

<?= htmlspecialchars(
    $row['source']['value']
    ?? ''
) ?>

</td>

<td>

<?= htmlspecialchars(
    $row['source']['scope']
    ?? ''
) ?>

</td>

<td>

<span class="badge bg-danger">

<?= htmlspecialchars(
    $row['scenario']
    ?? ''
) ?>

</span>

</td>

<td>

<?= htmlspecialchars(
    $row['events_count']
    ?? 0
) ?>

</td>

<td>

<?= htmlspecialchars(
    $row['message']
    ?? ''
) ?>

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
<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

function runCmd(string $cmd): string
{
    return trim(shell_exec($cmd . ' 2>/dev/null') ?? '');
}

function getAlerts(): array
{
    $json = runCmd(
        'sudo cscli alerts list -l 0 -o json'
    );

    $data = json_decode(
        $json,
        true
    );

    return is_array($data)
        ? $data
        : [];
}

/* ---------------------------------------------------------
 * Actions: Flush / Delete (POST + CSRF only)
 * ------------------------------------------------------- */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token  = $_POST['csrf'] ?? '';
    $action = $_POST['action'] ?? '';

    $commands = [
        'flush'  => 'sudo cscli alerts flush',
        'delete' => 'sudo cscli alerts delete --all',
    ];

    if (
        !hash_equals($_SESSION['csrf'], (string)$token)
        || !isset($commands[$action])
    ) {
        $_SESSION['flash'] = [
            'type' => 'danger',
            'text' => 'Invalid request.',
        ];
    } else {

        $output = [];
        $code   = 0;

        exec($commands[$action] . ' 2>&1', $output, $code);

        $_SESSION['flash'] = [
            'type' => $code === 0 ? 'success' : 'danger',
            'text' => ucfirst($action)
                . ($code === 0 ? ' OK' : ' failed (exit ' . $code . ')')
                . ($output ? ': ' . trim(implode("\n", $output)) : ''),
        ];
    }

    header('Location: alerts.php');
    exit;
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

$rows = getAlerts();

$manualAlerts = count(array_filter(
    $rows,
    fn($row) => ($row['scenario'] ?? '') === 'manual'
));

$search = trim($_GET['search'] ?? '');

if ($search !== '') {

    $rows = array_filter(
        $rows,
        fn($row) =>
            stripos(
                json_encode($row),
                $search
            ) !== false
    );
}

?>

<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Alerts</title>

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

<meta http-equiv="refresh" content="60">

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
}

</style>

</head>

<body>

<div class="container-fluid py-4">

<?php require __DIR__ . '/nav.php'; renderSidebar('alerts'); ?>

<h1 class="mb-4">
<?= pageIcon('alerts') ?>CrowdSec Alerts
</h1>


<?php if ($flash): ?>

<div class="alert alert-<?= htmlspecialchars($flash['type']) ?> flash">
    <?= htmlspecialchars($flash['text']) ?>
</div>

<?php endif; ?>

<div class="row mb-4 align-items-stretch">

<div class="col-md-3">

<div class="card bg-danger text-white h-100">

<div class="card-body text-center d-flex flex-column justify-content-center">

<h2><?= count($rows) ?></h2>

<div>Active Alerts 🚨</div>

<div class="small mt-1">
    <?= $manualAlerts ?> manual
</div>

</div>

</div>

</div>

<div class="col-auto d-flex flex-column gap-2">

    <form
        method="post"
        class="m-0 flex-fill d-flex"
        onsubmit="return confirm('Flush alerts? (cscli alerts flush: removes alerts by the default max-age / max-items limits)');">

        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="action" value="flush">

        <button type="submit" class="btn btn-warning px-4 flex-fill">
            🧹 Flush
        </button>

    </form>

    <form
        method="post"
        class="m-0 flex-fill d-flex"
        onsubmit="return confirm('DELETE ALL alerts? This cannot be undone.');">

        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf']) ?>">
        <input type="hidden" name="action" value="delete">

        <button type="submit" class="btn btn-dark px-4 flex-fill">
            🗑 Delete
        </button>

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
value="<?= htmlspecialchars($search) ?>">

</form>

</div>

<div class="table-responsive">

<table class="table table-striped table-hover mb-0">

<thead>

<tr>

<th>ID</th>
<th>IP / Range</th>
<th>Scope</th>
<th>Scenario</th>
<th>Events</th>
<th>Message</th>

</tr>

</thead>

<tbody>

<?php foreach($rows as $row): ?>

<tr>

<td>

<?= htmlspecialchars(
    $row['id']
    ?? ''
) ?>

</td>

<td class="smallmono">

<?= htmlspecialchars(
    $row['source']['value']
    ?? ''
) ?>

</td>

<td>

<?= htmlspecialchars(
    $row['source']['scope']
    ?? ''
) ?>

</td>

<td>

<span class="badge bg-danger">

<?= htmlspecialchars(
    $row['scenario']
    ?? ''
) ?>

</span>

</td>

<td>

<?= htmlspecialchars(
    $row['events_count']
    ?? 0
) ?>

</td>

<td>

<?= htmlspecialchars(
    $row['message']
    ?? ''
) ?>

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
