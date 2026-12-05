<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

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

if (isset($_GET['delete'])) {

    $id = (int)$_GET['delete'];

    runCmd(
        "sudo cscli decisions delete --id {$id}"
    );

    echo json_encode([
        'success' => true
    ]);

    exit;
}

if (isset($_POST['ban'])) {

    $target   = trim($_POST['target']);
    $reason   = trim($_POST['reason']) ?: 'manual';
    $duration = trim($_POST['duration']) ?: '8760h';

    if (filter_var($target, FILTER_VALIDATE_IP)) {

        runCmd(
            'sudo cscli decisions add --ip '
            . escapeshellarg($target)
            . ' --duration '
            . escapeshellarg($duration)
            . ' --reason '
            . escapeshellarg($reason)
        );
    }

    elseif (str_contains($target, '/')) {

        runCmd(
            'sudo cscli decisions add --range '
            . escapeshellarg($target)
            . ' --duration '
            . escapeshellarg($duration)
            . ' --reason '
            . escapeshellarg($reason)
        );
    }

    echo json_encode([
        'success' => true
    ]);

    exit;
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

#loading{
    display:none;
}

</style>

</head>

<body>

<div class="container-fluid py-4">

<h1 class="mb-4">
🛡 CrowdSec Decisions
</h1>

<div class="btn-group mb-4">

<a
href="index.php"
class="btn btn-dark">

📊 Dashboard

</a>

<a
href="alerts.php"
class="btn btn-danger">

🚨 Alerts

</a>

<a
href="decisions.php"
class="btn btn-primary active">

🛡 Decisions

</a>

    <a href="scenarios.php" class="btn btn-success">
        🧩 Scenarios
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


<div class="row mb-4">

    <div class="col-md-3">

        <div class="card bg-primary text-white">

            <div class="card-body text-center">

                <h2 id="decisionCount">0</h2>

                <div>Active Decisions</div>

            </div>

        </div>

    </div>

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

    (Array.isArray(data) ? data : []).forEach(alert => {

        (alert.decisions ?? []).forEach(decision => {

            rows.push({ alert, decision });

        });

    });

    document.getElementById(
        'decisionCount'
    ).innerText = rows.length;

    let html = '';

    rows.forEach(({ alert, decision }) => {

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

                <button
                    class="btn btn-success btn-sm"
                    onclick="unban(${Number(decision.id)})">

                    Unban

                </button>

            </td>

        </tr>`;
    });

    document.getElementById(
        'decisionTable'
    ).innerHTML = html;
}

async function unban(id)
{
    if (!confirm('Unban?'))
        return;

    await fetch(
        '?delete=' + id + '&t=' + Date.now()
    );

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

    await fetch(
        '',
        {
            method:'POST',
            body:formData
        }
    );

    this.reset();

    setTimeout(
        loadDecisions,
        500
    );
});

loadDecisions();

setInterval(
    loadDecisions,
    10000
);

</script>

</body>
</html>
