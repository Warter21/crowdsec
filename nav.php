<?php

/*
 * Shared sidebar. Usage in a page (inside <body>, before the page title):
 *
 *   <?php require __DIR__ . '/nav.php'; renderSidebar('alerts'); ?>
 *   <h1><?= pageIcon('alerts') ?> CrowdSec Alerts</h1>
 *
 * Needs nav.css and Bootstrap Icons in the page <head>.
 */

if (!function_exists('navItems')) {

    /* key => [file, label, Bootstrap Icons class] */
    function navItems(): array
    {
        return [
            'dashboard'   => ['index.php',       'Dashboard',   'bi-speedometer2'],
            'alerts'      => ['alerts.php',      'Alerts',      'bi-exclamation-triangle'],
            'decisions'   => ['decisions.php',   'Decisions',   'bi-shield-lock'],
            'hub'         => ['hub.php',         'Hub',         'bi-puzzle'],
            'allowlists'  => ['allowlists.php',  'Allowlists',  'bi-check-circle'],
            'bouncers'    => ['bouncers.php',    'Bouncers',    'bi-plug'],
            'machines'    => ['machines.php',    'Machines',    'bi-hdd-network'],
            'diagnostics' => ['diagnostics.php', 'Diagnostics', 'bi-activity'],
        ];
    }

    /* Same icon as in the sidebar, for the page title */
    function pageIcon(string $key): string
    {
        $icon = navItems()[$key][2] ?? 'bi-circle';

        return '<i class="bi ' . htmlspecialchars($icon) . ' me-2" aria-hidden="true"></i>';
    }
}

if (!function_exists('renderSidebar')) {

    function renderSidebar(string $active): void
    {
        $items = navItems();

        ?>
<aside class="app-sidebar" id="appSidebar">

    <div class="sb-brand">
        <i class="bi bi-shield-check" aria-hidden="true"></i>
        <span class="sb-label">CrowdSec</span>
    </div>

    <nav class="sb-nav">

        <?php foreach ($items as $key => [$href, $label, $icon]): ?>
            <a
                class="sb-item<?= $key === $active ? ' active' : '' ?>"
                href="<?= htmlspecialchars($href) ?>"
                title="<?= htmlspecialchars($label) ?>"
                <?= $key === $active ? 'aria-current="page"' : '' ?>>
                <i class="bi <?= htmlspecialchars($icon) ?>" aria-hidden="true"></i>
                <span class="sb-label"><?= htmlspecialchars($label) ?></span>
            </a>
        <?php endforeach; ?>

    </nav>

    <div class="sb-foot">

        <button type="button" class="sb-item" id="themeToggle" title="Toggle dark / light mode">
            <i class="bi bi-moon-stars" aria-hidden="true"></i>
            <span class="sb-label">Dark mode</span>
        </button>

        <button type="button" class="sb-item" id="sbToggle" title="Collapse">
            <i class="bi bi-chevron-double-left" aria-hidden="true"></i>
            <span class="sb-label">Collapse</span>
        </button>

    </div>

</aside>

<script>
(function () {

    var root     = document.documentElement;
    var themeBtn = document.getElementById('themeToggle');
    var sbBtn    = document.getElementById('sbToggle');

    function renderTheme() {
        var dark = root.getAttribute('data-bs-theme') === 'dark';
        themeBtn.querySelector('i').className = 'bi ' + (dark ? 'bi-sun' : 'bi-moon-stars');
        themeBtn.querySelector('.sb-label').textContent = dark ? 'Light mode' : 'Dark mode';
    }

    function renderSidebarBtn() {
        var collapsed = root.getAttribute('data-sidebar') === 'collapsed';
        sbBtn.querySelector('i').className =
            'bi ' + (collapsed ? 'bi-chevron-double-right' : 'bi-chevron-double-left');
        sbBtn.title = collapsed ? 'Expand' : 'Collapse';
    }

    themeBtn.addEventListener('click', function () {
        var t = root.getAttribute('data-bs-theme') === 'dark' ? 'light' : 'dark';
        root.setAttribute('data-bs-theme', t);
        try { localStorage.setItem('theme', t); } catch (e) {}
        renderTheme();
    });

    sbBtn.addEventListener('click', function () {
        var c = root.getAttribute('data-sidebar') === 'collapsed' ? 'expanded' : 'collapsed';
        root.setAttribute('data-sidebar', c);
        try { localStorage.setItem('sidebar', c); } catch (e) {}
        renderSidebarBtn();
    });

    renderTheme();
    renderSidebarBtn();

})();
</script>
        <?php
    }
}
