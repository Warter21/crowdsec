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

/* A bouncer pulling within this many seconds counts as online */
const ONLINE_SEC = 300;

/* True when a cscli call exits with 0 */
function cscliOk(string $args, int $timeout = 0): bool
{
    $out  = [];
    $code = 1;

    exec(
        ($timeout > 0 ? 'timeout ' . $timeout . ' ' : '')
        . 'sudo cscli ' . $args . ' 2>&1',
        $out,
        $code
    );

    return $code === 0;
}

/* Central API check is a network request: cached for 5 minutes */
function capiOk(): bool
{
    $file = sys_get_temp_dir() . '/crowdsec_dashboard_capi.json';

    $c = is_file($file)
        ? json_decode((string)@file_get_contents($file), true)
        : null;

    if (is_array($c) && isset($c['t'], $c['ok']) && time() - $c['t'] < 300) {
        return (bool)$c['ok'];
    }

    $ok = cscliOk('capi status', 10);

    @file_put_contents($file, json_encode(['t' => time(), 'ok' => $ok]), LOCK_EX);

    return $ok;
}

/* Log sources from `cscli metrics`: parsing ones first, then the rest */
function getLogSources(): array
{
    $m   = cscliJson('metrics');
    $acq = $m['acquisition'] ?? $m['Acquisition'] ?? [];

    if (!is_array($acq)) {
        return [];
    }

    $rank    = ['parsing' => 0, 'no parser' => 1, 'silent' => 2];
    $sources = [];

    foreach ($acq as $name => $v) {

        if (!is_array($v)) {
            continue;
        }

        $reads  = (int)($v['reads'] ?? $v['lines_read'] ?? 0);
        $parsed = (int)($v['parsed'] ?? $v['lines_parsed'] ?? 0);
        $poured = (int)($v['pour'] ?? $v['poured'] ?? 0);

        // parsed > 0: at least some lines match a parser
        // reads > 0 but nothing parsed: no parser fits this log
        $sources[] = [
            'name'   => (string)$name,
            'reads'  => $reads,
            'parsed' => $parsed,
            'poured' => $poured,
            'status' => $reads === 0
                ? 'silent'
                : ($parsed > 0 ? 'parsing' : 'no parser'),
        ];
    }

    usort(
        $sources,
        fn($a, $b) =>
            [$rank[$a['status']], $b['reads']] <=> [$rank[$b['status']], $a['reads']]
    );

    return $sources;
}

/* Registered bouncers: [total, online] */
function getBouncerStats(): array
{
    $data = cscliJson('bouncers list');

    if (isset($data['bouncers'])) {
        $data = $data['bouncers'];
    }

    $total  = 0;
    $online = 0;

    foreach ((array)$data as $b) {

        if (!is_array($b)) {
            continue;
        }

        $total++;

        $t = strtotime((string)($b['last_pull'] ?? $b['lastpull'] ?? ''));

        if (empty($b['revoked']) && $t && $t > 86400 * 365 && time() - $t <= ONLINE_SEC) {
            $online++;
        }
    }

    return [$total, $online];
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
$crowdsecVersion = runCmd(
    "cscli version | grep '^version:' | awk '{print \$2}' | cut -d'-' -f1"
);

/* Scenarios */
$scenarioStats = countBy($alerts, fn($r) => $r['scenario'] ?? 'unknown');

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

/* Active decisions (flattened) */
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

/* Active counters */
$alertCount    = count($alerts);
$decisionCount = count($flatDecisions);

/* Health: APIs, log sources, bouncers */
$lapiUp = cscliOk('lapi status', 10);
$capiUp = capiOk();

$logSources    = getLogSources();
$sourceTotal   = count($logSources);
$parsingCount  = count(array_filter($logSources, fn($x) => $x['status'] === 'parsing'));
$noParserCount = count(array_filter($logSources, fn($x) => $x['status'] === 'no parser'));

[$bTotal, $bOnline] = getBouncerStats();

if (!$lapiUp) {
    $apiValue = 'Down';
    $apiClass = 'bg-danger text-white';
} elseif (!$capiUp) {
    $apiValue = 'Degraded';
    $apiClass = 'bg-warning text-dark';
} else {
    $apiValue = 'OK';
    $apiClass = 'bg-success text-white';
}

if ($sourceTotal === 0) {
    $srcClass = 'bg-secondary text-white';
} elseif ($parsingCount === 0) {
    $srcClass = 'bg-danger text-white';
} else {
    $srcClass = 'bg-success text-white';
}

if ($bTotal === 0) {
    $bClass = 'bg-secondary text-white';
} elseif ($bOnline === $bTotal) {
    $bClass = 'bg-success text-white';
} elseif ($bOnline > 0) {
    $bClass = 'bg-warning text-dark';
} else {
    $bClass = 'bg-danger text-white';
}

$health = [
    [
        'label' => 'API Status 🔗',
        'value' => $apiValue,
        'sub'   => 'Local ' . ($lapiUp ? '✓' : '✕') . ' · Central ' . ($capiUp ? '✓' : '✕'),
        'class' => $apiClass,
        'title' => 'Local API: cscli lapi status. Central API: cscli capi status (checked every 5 minutes). Down = Local API unreachable, Degraded = only the Central API is unreachable.',
    ],
    [
        'label' => 'Log Sources 📖',
        'value' => $sourceTotal === 0 ? 'n/a' : $parsingCount . '/' . $sourceTotal,
        'sub'   => $sourceTotal === 0 ? 'no metrics' : 'parsing',
        'class' => $srcClass,
        'title' => 'Log sources with at least one parsed line / all configured sources (since the last CrowdSec restart)',
    ],
    [
        'label' => 'Bouncers 🔌',
        'value' => $bTotal === 0 ? '0' : $bOnline . '/' . $bTotal,
        'sub'   => $bTotal === 0 ? 'none registered' : 'online',
        'class' => $bClass,
        'title' => 'Bouncers that pulled within the last 5 minutes',
    ],
];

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

.stat-row{
    display:flex;
    flex-wrap:wrap;
    gap:1rem;
    margin-bottom:1.5rem;
}

.stat-item{
    flex:1 1 140px;
    min-width:0;
}

.value{
    font-size:1.75rem;
    font-weight:500;
    line-height:1;
}

.value-sm{
    font-size:1.5rem;
}

.label{
    margin-top:10px;
    font-size:.95rem;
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

<?php require __DIR__ . '/nav.php'; renderSidebar('dashboard'); ?>

<div class="d-flex justify-content-between align-items-center mb-4">

    <h1 class="mb-0">
        <?= pageIcon('dashboard') ?>
        CrowdSec Dashboard
    </h1>

    <span class="badge bg-secondary fs-6">
        <?= htmlspecialchars($crowdsecVersion) ?>
    </span>

</div>

<!-- ======================= STAT CARDS ======================= -->
<div class="stat-row">

    <!-- Last 24h Trend -->
    <div class="stat-item">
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
                     style="max-width:100%;height:auto"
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

    <div class="stat-item">
        <div class="card bg-danger text-white stat-card h-100">
            <div class="card-body text-center">
                <div class="value"><?= $alertCount ?></div>
                <div class="label">Active Alerts 🚨</div>
            </div>
        </div>
    </div>

    <div class="stat-item">
        <div class="card bg-primary text-white stat-card h-100">
            <div class="card-body text-center">
                <div class="value"><?= $decisionCount ?></div>
                <div class="label">Active Decisions 🛡</div>
            </div>
        </div>
    </div>

    <?php foreach ($health as $c): ?>
    <div class="stat-item">
        <div class="card <?= $c['class'] ?> stat-card h-100"
             title="<?= htmlspecialchars($c['title']) ?>">
            <div class="card-body text-center">
                <div class="value value-sm"><?= htmlspecialchars($c['value']) ?></div>
                <?php if ($c['sub'] !== ''): ?>
                    <div class="sub"><?= htmlspecialchars($c['sub']) ?></div>
                <?php endif; ?>
                <div class="label"><?= $c['label'] ?></div>
            </div>
        </div>
    </div>
    <?php endforeach; ?>

</div>

<!-- ======================= TABLES ======================= -->
<div class="row">

    <div class="col-12">
        <div class="card mb-4">
            <div class="card-header">📖 Log Sources
                <span class="text-muted small ms-1">since last restart</span>
            </div>
            <div class="card-body">
                <table class="table table-sm mb-0">
                    <thead>
                    <tr>
                        <th>Source</th>
                        <th style="width:120px">Lines read</th>
                        <th style="width:120px">Parsed</th>
                        <th style="width:120px" title="Lines poured into buckets (fed to the scenarios)">Poured</th>
                        <th style="width:120px">Status</th>
                    </tr>
                    </thead>
                    <tbody>
                    <?php if (!$logSources): ?>
                        <tr><td colspan="5" class="text-muted">No metrics available (is Prometheus enabled in CrowdSec?)</td></tr>
                    <?php endif; ?>
                    <?php foreach ($logSources as $i => $src): ?>
                        <tr<?= $i >= TOP_N ? ' class="extra-source d-none"' : '' ?>>
                            <td class="smallmono wrap"><?= htmlspecialchars($src['name']) ?></td>
                            <td><?= number_format($src['reads']) ?></td>
                            <td><?= number_format($src['parsed']) ?></td>
                            <td><?= number_format($src['poured']) ?></td>
                            <td>
                                <?php if ($src['status'] === 'parsing'): ?>
                                    <span class="badge bg-success">parsing</span>
                                <?php elseif ($src['status'] === 'no parser'): ?>
                                    <span class="badge bg-secondary"
                                          title="Lines are read, but no parser matches this log">no parser</span>
                                <?php else: ?>
                                    <span class="badge bg-secondary"
                                          title="No lines read since the last restart">silent</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                <?php if (count($logSources) > TOP_N): ?>
                    <div class="mt-2 small">
                        <button
                            type="button"
                            class="btn btn-link btn-sm p-0 align-baseline"
                            id="toggleSources"
                            data-more="Show all <?= count($logSources) ?> sources"
                            data-less="Show top <?= TOP_N ?> only">
                            Show all <?= count($logSources) ?> sources
                        </button>
                        <?php if ($noParserCount > 0): ?>
                            <span class="text-muted ms-2">
                                (<?= $noParserCount ?> without a matching parser)
                            </span>
                        <?php endif; ?>
                    </div>
                    <script>
                    (function () {
                        var btn  = document.getElementById('toggleSources');
                        var open = false;

                        try { open = sessionStorage.getItem('sourcesOpen') === '1'; } catch (e) {}

                        function render() {
                            document.querySelectorAll('.extra-source').forEach(function (r) {
                                r.classList.toggle('d-none', !open);
                            });
                            btn.textContent = open ? btn.dataset.less : btn.dataset.more;
                        }

                        btn.addEventListener('click', function () {
                            open = !open;
                            try { sessionStorage.setItem('sourcesOpen', open ? '1' : '0'); } catch (e) {}
                            render();
                        });

                        render();
                    })();
                    </script>
                <?php endif; ?>
            </div>
        </div>
    </div>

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
