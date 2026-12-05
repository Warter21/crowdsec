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
        'sudo cscli alerts list -o json'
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

<link
href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"
rel="stylesheet">

<meta http-equiv="refresh" content="60">

<style>

body{
    background:#f5f6f8;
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

<h1 class="mb-4">
🚨 CrowdSec Alerts
</h1>

<div class="btn-group mb-4">

    <a href="index.php" class="btn btn-dark">
        📊 Dashboard
    </a>

    <a href="alerts.php" class="btn btn-danger active">
        🚨 Alerts
    </a>

    <a href="decisions.php" class="btn btn-primary">
        🛡 Decisions
    </a>

    <a href="scenarios.php" class="btn btn-success">
        🧩 Scenarios
    </a>

</div>

<?php if ($flash): ?>

<div class="alert alert-<?= htmlspecialchars($flash['type']) ?> flash">
    <?= htmlspecialchars($flash['text']) ?>
</div>

<?php endif; ?>

<div class="row mb-4 align-items-stretch">

<div class="col-md-3">

<div class="card bg-danger text-white h-100">

<div class="card-body text-center">

<h2><?= count($rows) ?></h2>

<div>Active Alerts</div>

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
