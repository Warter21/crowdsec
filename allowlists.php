<?php

error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

const LIST_RE     = '~^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$~';
const DURATION_RE = '~^(\d+[smhd])+$~';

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

function cscliJson(string $args): mixed
{
    return json_decode(runCmd('sudo cscli ' . $args . ' -o json'), true);
}

/* IPv4 / IPv6 address or CIDR range */
function isIpOrRange(string $v): bool
{
    if (filter_var($v, FILTER_VALIDATE_IP)) {
        return true;
    }

    if (substr_count($v, '/') !== 1) {
        return false;
    }

    [$ip, $prefix] = explode('/', $v);

    if (!ctype_digit($prefix)) {
        return false;
    }

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $max = 32;
    } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $max = 128;
    } else {
        return false;
    }

    return (int)$prefix <= $max;
}

/* "0001-01-01..." / empty = no value */
function fmtTime(mixed $v, string $empty = '–'): string
{
    if (!$v) {
        return $empty;
    }

    $t = strtotime((string)$v);

    if ($t === false || $t <= 86400 * 365) {
        return $empty;
    }

    return date('Y-m-d H:i', $t);
}

/* Allowlists with their entries (list -> inspect fallback) */
function getAllowlists(): array
{
    $data = cscliJson('allowlists list');

    if (is_array($data) && isset($data['allowlists'])) {
        $data = $data['allowlists'];
    }

    if (!is_array($data)) {
        return [];
    }

    $out = [];

    foreach ($data as $key => $a) {

        if (!is_array($a)) {
            continue;
        }

        if (!isset($a['name']) && is_string($key)) {
            $a['name'] = $key;
        }

        if (empty($a['name'])) {
            continue;
        }

        if (!isset($a['items']) || !is_array($a['items'])) {

            $d = cscliJson('allowlists inspect ' . escapeshellarg($a['name']));

            if (is_array($d) && isset($d[0]) && is_array($d[0])) {
                $d = $d[0];
            }

            $a['items'] = (is_array($d) && is_array($d['items'] ?? null))
                ? $d['items']
                : [];

            foreach (['description', 'created_at', 'updated_at'] as $f) {
                if (!isset($a[$f]) && is_array($d) && isset($d[$f])) {
                    $a[$f] = $d[$f];
                }
            }
        }

        $out[] = $a;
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

    $token   = (string)($_POST['csrf'] ?? '');
    $action  = (string)($_POST['action'] ?? '');
    $list    = trim((string)($_POST['list'] ?? ''));
    $value   = trim((string)($_POST['value'] ?? ''));
    $exp     = trim((string)($_POST['expiration'] ?? ''));
    $comment = trim((string)($_POST['comment'] ?? ''));
    $desc    = trim((string)($_POST['description'] ?? ''));

    $cmd   = null;
    $error = null;

    if (!hash_equals($_SESSION['csrf'], $token)) {

        $error = 'Invalid request.';

    } else {

        switch ($action) {

            case 'create':
                if (!preg_match(LIST_RE, $list)) {
                    $error = 'Invalid allowlist name (letters, digits, _ . - only).';
                } elseif ($desc === '') {
                    $error = 'Description is required.';
                } else {
                    $cmd = 'sudo cscli allowlists create '
                         . escapeshellarg($list)
                         . ' -d ' . escapeshellarg(mb_substr($desc, 0, 200));
                }
                break;

            case 'delete':
                if (!preg_match(LIST_RE, $list)) {
                    $error = 'Invalid allowlist name.';
                } else {
                    $cmd = 'sudo cscli allowlists delete ' . escapeshellarg($list);
                }
                break;

            case 'add':
                if (!preg_match(LIST_RE, $list)) {
                    $error = 'Choose an allowlist.';
                } elseif (!isIpOrRange($value)) {
                    $error = 'Invalid value (expected an IP address or a CIDR range).';
                } elseif ($exp !== '' && !preg_match(DURATION_RE, $exp)) {
                    $error = 'Invalid expiration (examples: 30m, 12h, 7d, 1h30m).';
                } else {
                    $cmd = 'sudo cscli allowlists add '
                         . escapeshellarg($list) . ' '
                         . escapeshellarg($value);

                    if ($exp !== '') {
                        $cmd .= ' -e ' . escapeshellarg($exp);
                    }

                    if ($comment !== '') {
                        $cmd .= ' -d ' . escapeshellarg(mb_substr($comment, 0, 200));
                    }
                }
                break;

            case 'remove':
                if (!preg_match(LIST_RE, $list) || !isIpOrRange($value)) {
                    $error = 'Invalid allowlist or value.';
                } else {
                    $cmd = 'sudo cscli allowlists remove '
                         . escapeshellarg($list) . ' '
                         . escapeshellarg($value);
                }
                break;

            case 'check':
                if (!isIpOrRange($value)) {
                    $error = 'Invalid value (expected an IP address or a CIDR range).';
                } else {
                    $cmd = 'sudo cscli allowlists check ' . escapeshellarg($value);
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

        $label = ucfirst($action)
               . (($list . $value) !== '' ? ' ' . trim($list . ' ' . $value) : '');

        $_SESSION['flash'] = [
            'type' => $code === 0 ? 'success' : 'danger',
            'text' => $label
                . ($code === 0 ? ' OK' : ' failed (exit ' . $code . ')')
                . ($text !== '' ? ":\n" . $text : ''),
        ];
    }

    header('Location: allowlists.php');
    exit;
}

$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

/* ---------------------------------------------------------
 * Data
 * ------------------------------------------------------- */

$lists = getAllowlists();

$totalEntries = array_sum(
    array_map(fn($a) => count($a['items'] ?? []), $lists)
);

?>

<!doctype html>
<html>
<head>

<meta charset="utf-8">

<title>CrowdSec Allowlists</title>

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

</style>

</head>

<body>

<div class="container-fluid py-4">

<h1 class="mb-4">
✅ CrowdSec Allowlists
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

    <a href="allowlists.php" class="btn btn-info active">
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

    <div class="col-md-3 mb-3 mb-md-0">

        <div class="card bg-info h-100">

            <div class="card-body text-center">

                <h2><?= count($lists) ?></h2>

                <div>Allowlists ✅</div>

                <div class="small mt-1">
                    <?= (int)$totalEntries ?> entries
                </div>

            </div>

        </div>

    </div>

    <div class="col-md-9">

        <div class="card h-100">

            <div class="card-header">
                🔎 Check IP / Range
            </div>

            <div class="card-body">

                <form method="post" class="m-0">

                    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
                    <input type="hidden" name="action" value="check">

                    <div class="row g-2">

                        <div class="col-md-9">
                            <input
                                class="form-control smallmono"
                                name="value"
                                placeholder="IP or CIDR (e.g. 203.0.113.7)"
                                autocomplete="off"
                                required>
                        </div>

                        <div class="col-md-3">
                            <button class="btn btn-secondary w-100">
                                Check
                            </button>
                        </div>

                    </div>

                </form>

            </div>

        </div>

    </div>

</div>

<div class="row">

    <div class="col-lg-6 mb-4">

        <div class="card h-100">

            <div class="card-header">
                ➕ Create Allowlist
            </div>

            <div class="card-body">

                <form method="post" class="m-0">

                    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
                    <input type="hidden" name="action" value="create">

                    <div class="row g-2">

                        <div class="col-md-4">
                            <input
                                class="form-control smallmono"
                                name="list"
                                placeholder="name"
                                maxlength="64"
                                autocomplete="off"
                                required>
                        </div>

                        <div class="col-md-5">
                            <input
                                class="form-control"
                                name="description"
                                placeholder="description"
                                maxlength="200"
                                required>
                        </div>

                        <div class="col-md-3">
                            <button class="btn btn-success w-100">
                                Create
                            </button>
                        </div>

                    </div>

                </form>

            </div>

        </div>

    </div>

    <div class="col-lg-6 mb-4">

        <div class="card h-100">

            <div class="card-header">
                ✅ Add Entry
            </div>

            <div class="card-body">

                <form method="post" class="m-0">

                    <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
                    <input type="hidden" name="action" value="add">

                    <div class="row g-2">

                        <div class="col-md-5">
                            <select class="form-select" name="list" required <?= $lists ? '' : 'disabled' ?>>
                                <?php if (!$lists): ?>
                                    <option value="">Create an allowlist first</option>
                                <?php endif; ?>
                                <?php foreach ($lists as $a): ?>
                                    <option value="<?= h($a['name']) ?>">
                                        <?= h($a['name']) ?>
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </div>

                        <div class="col-md-7">
                            <input
                                class="form-control smallmono"
                                name="value"
                                placeholder="IP or CIDR"
                                autocomplete="off"
                                required>
                        </div>

                        <div class="col-md-3">
                            <input
                                class="form-control"
                                name="expiration"
                                placeholder="expires (e.g. 7d)"
                                autocomplete="off">
                        </div>

                        <div class="col-md-5">
                            <input
                                class="form-control"
                                name="comment"
                                placeholder="comment"
                                maxlength="200">
                        </div>

                        <div class="col-md-4">
                            <button class="btn btn-success w-100" <?= $lists ? '' : 'disabled' ?>>
                                Add
                            </button>
                        </div>

                    </div>

                </form>

            </div>

        </div>

    </div>

</div>

<?php if (!$lists): ?>

<div class="card">
    <div class="card-body text-muted">
        No allowlists yet.
    </div>
</div>

<?php endif; ?>

<?php foreach ($lists as $a):

    $name    = (string)$a['name'];
    $items   = array_values($a['items'] ?? []);
    $managed = !empty($a['console_managed'])
            || !empty($a['managed_by_console'])
            || !empty($a['from_console']);

?>

<div class="card mb-4">

    <div class="card-header d-flex align-items-center gap-2">

        <div class="flex-grow-1">

            <strong class="smallmono"><?= h($name) ?></strong>

            <span class="badge bg-secondary ms-1">
                <?= count($items) ?>
            </span>

            <?php if ($managed): ?>
                <span class="badge bg-warning text-dark ms-1">console managed</span>
            <?php endif; ?>

            <?php if (!empty($a['description'])): ?>
                <span class="text-muted ms-2"><?= h($a['description']) ?></span>
            <?php endif; ?>

        </div>

        <?php
        actionForm(
            'delete',
            '🗑 Delete list',
            'btn btn-danger btn-sm',
            'Delete allowlist ' . $name . ' and all of its entries?',
            ['list' => $name],
            $managed
        );
        ?>

    </div>

    <div class="table-responsive">

        <table class="table table-striped table-hover mb-0 align-middle">

            <thead>

            <tr>
                <th>IP / Range</th>
                <th>Comment</th>
                <th>Expires</th>
                <th>Created</th>
                <th></th>
            </tr>

            </thead>

            <tbody>

            <?php if (!$items): ?>

                <tr>
                    <td colspan="5" class="text-muted">Empty</td>
                </tr>

            <?php endif; ?>

            <?php foreach ($items as $item):

                $value = (string)($item['value'] ?? '');

            ?>

                <tr>

                    <td class="smallmono"><?= h($value) ?></td>

                    <td><?= h($item['description'] ?? $item['comment'] ?? '') ?></td>

                    <td><?= h(fmtTime($item['expiration'] ?? null, 'never')) ?></td>

                    <td><?= h(fmtTime($item['created_at'] ?? null)) ?></td>

                    <td class="text-end">
                        <?php
                        actionForm(
                            'remove',
                            'Remove',
                            'btn btn-danger btn-sm',
                            'Remove ' . $value . ' from ' . $name . '?',
                            ['list' => $name, 'value' => $value],
                            $managed
                        );
                        ?>
                    </td>

                </tr>

            <?php endforeach; ?>

            </tbody>

        </table>

    </div>

</div>

<?php endforeach; ?>

</div>

</body>
</html>
