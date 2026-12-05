<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

const TOP_N = 5;

/* ---------------------------------------------------------
 * Helpers
 * ------------------------------------------------------- */

function runCmd(string $cmd): string
{
    return trim(shell_exec($cmd . ' 2>/dev/null') ?? '');
}

function cscliJson(string $args): array
{
    $data = json_decode(
        runCmd('sudo cscli ' . $args . ' -o json'),
        true
    );

    return is_array($data) ? $data : [];
}

function getAlerts(): array
{
    return cscliJson('alerts list -l 0');
}

function getDecisions(): array
{
    return cscliJson('decisions list');
}

/* Last 48h alerts with events -> trend + probing targets */
function getRecentAlerts(): array
{
    return cscliJson('alerts list --since 48h -l 0');
}

function countBy(array $rows, callable $keyFn): array
{
    $stats = [];

    foreach ($rows as $row) {
        $key = $keyFn($row);

        if ($key === null || $key === '') {
            continue;
        }

        $stats[$key] = ($stats[$key] ?? 0) + 1;
    }

    arsort($stats);

    return $stats;
}

function flagLabel(string $cc): string
{
    $safe = htmlspecialchars($cc);

    if (!preg_match('/^[A-Za-z]{2}$/', $cc)) {
        return $safe;
    }

    return '<span class="fi fi-' . strtolower($cc) . '"></span> ' . $safe;
}

function alertTime(array $a): int
{
    $t = strtotime($a['start_at'] ?? $a['created_at'] ?? '');

    return $t ?: 0;
}

/**
 * Renders a "label | count" stat card.
 * $rows = [label => count]
 */
function renderStatTable(
    string $title,
    string $header,
    array $rows,
    bool $mono = false,
    ?callable $labelFn = null
): void {
    ?>
    <div class="col-lg-6">
        <div class="card mb-4">
            <div class="card-header"><?= $title ?></div>
            <div class="card-body">
                <table class="table table-sm mb-0">
                    <thead>
                    <tr>
                        <th><?= htmlspecialchars($header) ?></th>
                        <th style="width:80px">Count</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if (!$rows): ?>
                        <tr><td colspan="2" class="text-muted">No data</td></tr>
                    <?php endif; ?>
                    <?php foreach (array_slice($rows, 0, TOP_N, true) as $label => $count): ?>
                        <tr>
                            <td class="<?= $mono ? 'smallmono' : '' ?> wrap">
                                <?= $labelFn
                                    ? $labelFn((string)$label)
                                    : htmlspecialchars((string)$label) ?>
                            </td>
                            <td><?= (int)$count ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <?php
}

/* ---------------------------------------------------------
 * Data
 * ------------------------------------------------------- */

$alerts    = getAlerts();
$decisions = getDecisions();
$recent    = getRecentAlerts();

/* Scenarios */
$scenarioStats = countBy($alerts, fn($r) => $r['scenario'] ?? 'unknown');
$topScenario   = array_key_first($scenarioStats) ?? '-';

/* Unique sources */
$uniqueAttackers = count(
    array_unique(
        array_filter(
            array_map(fn($r) => $r['source']['value'] ?? '', $alerts)
        )
    )
);

/* Top countries */
$countryStats = countBy($alerts, fn($r) => $r['source']['cn'] ?? '');

/* Most active ASN */
$asnStats = countBy($alerts, function ($r) {
    $num = $r['source']['as_number'] ?? '';
    $name = $r['source']['as_name'] ?? '';

    if ($num === '' && $name === '') {
        return null;
    }

    return trim(($num !== '' ? 'AS' . ltrim((string)$num, 'ASas') . ' ' : '') . $name);
});

/* Top CVEs (from scenario names, e.g. crowdsecurity/CVE-2021-41773) */
$cveStats = [];
foreach ($alerts as $r) {
    if (preg_match_all('/CVE-\d{4}-\d{4,7}/i', $r['scenario'] ?? '', $m)) {
        foreach ($m[0] as $cve) {
            $cve = strtoupper($cve);
            $cveStats[$cve] = ($cveStats[$cve] ?? 0) + 1;
        }
    }
}
arsort($cveStats);

/* Last decision (newest id) */
$flatDecisions = [];
foreach ($decisions as $row) {
    if (isset($row['decisions']) && is_array($row['decisions'])) {
        // nested format: alerts with an empty list simply have no decision
        foreach ($row['decisions'] as $d) {
            $d['scenario'] = $d['scenario'] ?? $row['scenario'] ?? '';
            $flatDecisions[] = $d;
        }
    } else {
        $flatDecisions[] = $row; // flat format
    }
}
usort($flatDecisions, fn($a, $b) => ($b['id'] ?? 0) <=> ($a['id'] ?? 0));
$lastDecision = $flatDecisions[0] ?? null;

/* Active counters */
$alertCount    = count($alerts);
$decisionCount = count($flatDecisions);

/* Last 24h trend (+ previous 24h for comparison) */
$now      = time();
$buckets  = array_fill(0, 24, 0);
$prev24   = 0;
$cur24    = 0;
$probing  = [];

foreach ($recent as $a) {
    $age = max(0, $now - alertTime($a));

    if ($age < 86400) {
        $cur24++;
        $buckets[23 - intdiv($age, 3600)]++;

        /* probing targets: http_path from events meta */
        foreach ($a['events'] ?? [] as $ev) {
            foreach ($ev['meta'] ?? [] as $meta) {
                if (($meta['key'] ?? '') === 'http_path' && ($meta['value'] ?? '') !== '') {
                    $p = $meta['value'];
                    $probing[$p] = ($probing[$p] ?? 0) + 1;
                }
            }
        }
    } elseif ($age < 172800) {
        $prev24++;
    }
}
arsort($probing);

$trendPct = $prev24 > 0
    ? (int)round(($cur24 - $prev24) / $prev24 * 100)
    : null;

$maxBucket = max(1, max($buckets));

?>

<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Dashboard</title>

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

<link
href="https://cdn.jsdelivr.net/npm/flag-icons@7.2.3/css/flag-icons.min.css"
rel="stylesheet">

<meta http-equiv="refresh" content="60">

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

.wrap{
    word-break:break-all;
}

.stat-card .card-body{
    min-height:20px;
    display:flex;
    flex-direction:column;
    justify-content:center;
    align-items:center;
}

.value{
    font-size:2rem;
    font-weight:500;
    line-height:1;
}

.scenario-value{
    font-size:1rem;
    max-width:100%;
    word-break:break-word;
    text-align:center;
    line-height:1.3;
}

.ip-value{
    font-size:1.2rem;
    font-family:monospace;
}

.label{
    margin-top:10px;
    font-size:1rem;
}

.sub{
    margin-top:4px;
    font-size:.75rem;
    opacity:.85;
    text-align:center;
    word-break:break-word;
}

.spark{
    margin-top:6px;
}

</style>

</head>

<body>

<div class="container-fluid py-4">

<h1 class="mb-4">
📊 CrowdSec Dashboard
</h1>

<div class="btn-group mb-4">

    <a href="index.php" class="btn btn-dark active">📊 Dashboard</a>
    <a href="alerts.php" class="btn btn-danger">🚨 Alerts</a>
    <a href="decisions.php" class="btn btn-primary">🛡 Decisions</a>

    <a href="scenarios.php" class="btn btn-success">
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


<!-- ======================= STAT CARDS ======================= -->
<div class="row mb-4">

    <!-- Last 24h Trend -->
    <div class="col-xl-2 col-md-4 mb-3">
        <div class="card bg-warning text-dark stat-card h-100">
            <div class="card-body text-center">
                <div class="value">
                    <?= $cur24 ?>
                    <?php if ($trendPct !== null): ?>
                        <small style="font-size:.9rem">
                            <?= $trendPct > 0 ? '▲' : ($trendPct < 0 ? '▼' : '■') ?>
                            <?= abs($trendPct) ?>%
                        </small>
                    <?php endif; ?>
                </div>

                <svg class="spark" width="120" height="28" viewBox="0 0 120 28"
                     fill="currentColor" aria-hidden="true">
                    <?php foreach ($buckets as $i => $b):
                        $h = max(1, (int)round($b / $maxBucket * 26));
                    ?>
                        <rect x="<?= $i * 5 ?>" y="<?= 28 - $h ?>"
                              width="4" height="<?= $h ?>" opacity=".75"/>
                    <?php endforeach; ?>
                </svg>

                <div class="label">Last 24h Trend 📈</div>
            </div>
        </div>
    </div>

    <!-- Last Decisions -->
    <div class="col-xl-2 col-md-4 mb-3">
        <div class="card bg-secondary text-white stat-card h-100">
            <div class="card-body text-center">
                <?php if ($lastDecision): ?>
                    <div class="value ip-value">
                        <?= htmlspecialchars((string)($lastDecision['value'] ?? '-')) ?>
                    </div>
                    <div class="sub">
                        <?= htmlspecialchars(
                            trim(
                                ($lastDecision['type'] ?? '')
                                . ' · '
                                . ($lastDecision['scenario'] ?? '')
                                . ((isset($lastDecision['duration']) && $lastDecision['duration'] !== '')
                                    ? ' · ' . $lastDecision['duration']
                                    : ''),
                                ' ·'
                            )
                        ) ?>
                    </div>
                <?php else: ?>
                    <div class="value">-</div>
                <?php endif; ?>
                <div class="label">Last Decision 🔨</div>
            </div>
        </div>
    </div>

    <div class="col-xl-2 col-md-4 mb-3">
        <div class="card bg-danger text-white stat-card h-100">
            <div class="card-body text-center">
                <div class="value"><?= $alertCount ?></div>
                <div class="label">Active Alerts 🚨</div>
            </div>
        </div>
    </div>

    <div class="col-xl-2 col-md-4 mb-3">
        <div class="card bg-primary text-white stat-card h-100">
            <div class="card-body text-center">
                <div class="value"><?= $decisionCount ?></div>
                <div class="label">Active Decisions 🛡</div>
            </div>
        </div>
    </div>

    <div class="col-xl-2 col-md-4 mb-3">
        <div class="card bg-success text-white stat-card h-100">
            <div class="card-body text-center">
                <div class="value scenario-value">
                    <?= htmlspecialchars($topScenario) ?>
                </div>
                <div class="label">Top Scenario 🔥</div>
            </div>
        </div>
    </div>

    <div class="col-xl-2 col-md-4 mb-3">
        <div class="card bg-dark text-white stat-card h-100">
            <div class="card-body text-center">
                <div class="value"><?= $uniqueAttackers ?></div>
                <div class="label">Unique Sources 🌐</div>
            </div>
        </div>
    </div>

</div>

<!-- ======================= TABLES ======================= -->
<div class="row">

    <?php
    renderStatTable('🔥 Top Scenarios', 'Scenario', $scenarioStats);
    ?>

    <div class="col-lg-6">
        <div class="card mb-4">
            <div class="card-header">🚨 Latest Alerts</div>
            <div class="card-body">
                <table class="table table-sm mb-0">
                    <thead>
                    <tr>
                        <th>IP</th>
                        <th>Scenario</th>
                        <th>Events</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php foreach (array_slice($alerts, 0, TOP_N) as $row): ?>
                        <tr>
                            <td class="smallmono">
                                <?= htmlspecialchars($row['source']['value'] ?? '') ?>
                            </td>
                            <td><?= htmlspecialchars($row['scenario'] ?? '') ?></td>
                            <td><?= (int)($row['events_count'] ?? 0) ?></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <?php
    renderStatTable('🌍 Top Countries',        'Country',        $countryStats, false, 'flagLabel');
    renderStatTable('🏢 Most Active ASN',      'ASN',            $asnStats);
    renderStatTable('🦠 Top CVEs',             'CVE',            $cveStats, true);
    renderStatTable('🎯 Top Probing Targets (24h)', 'Path',      $probing, true);
    ?>

</div>

</div>

</body>
</html>
