# CrowdSec PHP Dashboard

A lightweight PHP web dashboard for [CrowdSec](https://www.crowdsec.net/). It talks to the local `cscli` binary, so no database, no framework and no extra dependencies are needed.

> Unofficial community project, not affiliated with CrowdSec.

## Pages

All pages share a collapsible sidebar with icons, a dark / light mode switch and a collapse button (both choices are remembered in the browser). The sidebar lives in the shared files `nav.php` and `nav.css`, which have to be copied next to the pages.

| File | Description |
|------|-------------|
| `index.php` | Overview dashboard |
| `alerts.php` | Alert list with search, flush and delete |
| `decisions.php` | Active decisions with ban / unban / allow / import |
| `hub.php` | Hub items (scenarios, collections, parsers, postoverflows) with install / upgrade / remove |
| `allowlists.php` | Allowlist management (IPs and ranges CrowdSec should never block) |
| `bouncers.php` | Registered bouncers with health status, add / delete / prune |
| `machines.php` | Registered machines (log processors) with health status, validate / delete / prune |
| `diagnostics.php` | Explain log lines (`cscli explain`) and test notification plugins |
| `nav.php`, `nav.css` | Shared sidebar (menu, icons, theme switch) |

### Dashboard (`index.php`)

Stat cards:

- **Last 24h Trend**: alerts in the last 24 hours, change vs. the previous 24 hours, and an hourly sparkline
- **Active Alerts**
- **Active Decisions**
- **API Status**: Local API (`cscli lapi status`) and Central API (`cscli capi status`, cached for 5 minutes) in one card
- **Log Sources**: log sources with at least one parsed line / all configured sources
- **Bouncers**: bouncers online (pulled within the last 5 minutes) / registered

Tables (5 rows each):

- **Log Sources**: lines read, parsed and poured per log file. Sources without a matching parser are listed last. The first 5 are shown, the rest can be expanded
- **Top Scenarios**
- **Latest Alerts**
- **Top Countries** (with flag icons)
- **Most Active ASN**
- **Top CVEs** (extracted from scenario names)
- **Top Probing Targets** (most requested `http_path` values in the last 24 hours)

The page refreshes itself every 60 seconds.

### Alerts (`alerts.php`)

- Alert list with free-text search (refreshes every 60 seconds)
- **Flush** button (`cscli alerts flush`)
- **Delete** button (`cscli alerts delete --all`)

### Decisions (`decisions.php`)

- Live list of active decisions (refreshes every 10 seconds)
- Manual **ban** of an IP or a CIDR range, with custom reason and duration
- One-click **Unban**
- **Allow** button: removes the decision and adds the IP / range to an allowlist named `dashboard` (created automatically), so CrowdSec does not ban it again
- **Import** decisions from a file (plain IP/CIDR list, CSV or JSON, up to 5 MB). Plain lists are cleaned first: comments and invalid lines are skipped, and IPs and ranges are imported separately

### Hub (`hub.php`)

- Tabs for **scenarios**, **collections**, **parsers** and **postoverflows**
- List of installed items with version, status and description (collections also show what they contain)
- **Hub Update** (`cscli hub update`) and **Upgrade All** (`cscli hub upgrade`)
- **Reload CrowdSec** button to apply changes
- **Install** an item by name (with autocomplete from the hub)
- **Upgrade** and **Remove** buttons on every row, plus a **Force remove** switch above the table (adds `--force` to Remove; it resets on every page load)
- Scenarios tab: **Simulate** / **Go live** toggle per scenario (`cscli simulation`). Simulated scenarios only log alerts and do not ban. The state is read from `simulation.yaml`, and a banner appears when global simulation is on

### Allowlists (`allowlists.php`)

- All allowlists with their entries (value, comment, expiration, creation time)
- Create and delete allowlists
- Add entries (IP or CIDR) with an optional expiration (e.g. `7d`) and comment, and remove them
- **Check** whether an IP or range is already allowlisted
- Console-managed allowlists are shown as read-only

Requires a CrowdSec version that ships `cscli allowlists` (also needed by the **Allow** button on the Decisions page).

### Bouncers (`bouncers.php`)

- All registered bouncers with type, version, IP, auth type, creation time and last pull
- Health status per bouncer based on the last pull (online < 5 min, delayed < 1 h, otherwise offline) and an overall health color on the summary card
- **Add** a bouncer (the API key is displayed once, right after adding)
- **Delete** a single bouncer and **Prune** bouncers that have not pulled for a given time
- Refreshes every 30 seconds, except while a form is in use or a message is shown

### Machines (`machines.php`)

- All registered machines (log processors) with IP, version, OS, auth type, last heartbeat, last push and creation time
- Health status per machine based on the last heartbeat (online < 5 min, delayed < 1 h, otherwise offline), plus a "not validated" state
- **Validate** machines that registered but are still waiting for approval
- **Delete** a single machine and **Prune** machines with no heartbeat for a given time (optionally only the ones that are not validated)
- Refreshes every 30 seconds, except while a form is in use or a message is shown

### Diagnostics (`diagnostics.php`)

- **Explain**: paste log lines (max. 100 lines / 20 KB), pick the log type and see which parsers and scenarios process them (`cscli explain`), with optional verbose output and a failures-only filter
- **Notification plugins**: the configured plugins with their type, active state and profile, and a **Send test** button per plugin (`cscli notifications test`). Plugins that are not used by any profile are greyed out, but can still be tested

## Requirements

- PHP 8.0 or newer with the `mbstring` extension and working sessions (used for CSRF protection)
- `exec`, `shell_exec` and `proc_open` must not be listed in `disable_functions`
- A web server running PHP (Apache, nginx + PHP-FPM, ...)
- CrowdSec with `cscli` available on the same machine, and the `timeout` command (coreutils)
- Internet access in the browser (Bootstrap, Bootstrap Icons and flag-icons are loaded from a CDN)

## Sudoers

The web server user has to be allowed to run a few `cscli` commands through `sudo`, because the pages call `sudo cscli ...`. Create a dedicated file with `visudo` and adjust the user name (`www-data` on Debian/Ubuntu) and the binary paths (check with `which cscli systemctl env`):

```
# visudo -f /etc/sudoers.d/crowdsec-dashboard
www-data ALL=(root) NOPASSWD: \
    /usr/bin/cscli alerts list *, \
    /usr/bin/cscli alerts flush, \
    /usr/bin/cscli alerts delete --all, \
    /usr/bin/cscli decisions list *, \
    /usr/bin/cscli decisions add *, \
    /usr/bin/cscli decisions delete *, \
    /usr/bin/cscli decisions import *, \
    /usr/bin/cscli scenarios list *, \
    /usr/bin/cscli scenarios install *, \
    /usr/bin/cscli scenarios upgrade *, \
    /usr/bin/cscli scenarios remove *, \
    /usr/bin/cscli collections list *, \
    /usr/bin/cscli collections install *, \
    /usr/bin/cscli collections upgrade *, \
    /usr/bin/cscli collections remove *, \
    /usr/bin/cscli parsers list *, \
    /usr/bin/cscli parsers install *, \
    /usr/bin/cscli parsers upgrade *, \
    /usr/bin/cscli parsers remove *, \
    /usr/bin/cscli postoverflows list *, \
    /usr/bin/cscli postoverflows install *, \
    /usr/bin/cscli postoverflows upgrade *, \
    /usr/bin/cscli postoverflows remove *, \
    /usr/bin/cscli allowlists list *, \
    /usr/bin/cscli allowlists inspect *, \
    /usr/bin/cscli allowlists check *, \
    /usr/bin/cscli allowlists create *, \
    /usr/bin/cscli allowlists add *, \
    /usr/bin/cscli allowlists remove *, \
    /usr/bin/cscli allowlists delete *, \
    /usr/bin/cscli bouncers list *, \
    /usr/bin/cscli bouncers add *, \
    /usr/bin/cscli bouncers delete *, \
    /usr/bin/cscli bouncers prune *, \
    /usr/bin/cscli metrics *, \
    /usr/bin/cscli lapi status, \
    /usr/bin/cscli capi status, \
    /usr/bin/cscli machines list *, \
    /usr/bin/cscli machines validate *, \
    /usr/bin/cscli machines delete *, \
    /usr/bin/cscli machines prune *, \
    /usr/bin/cscli simulation enable *, \
    /usr/bin/cscli simulation disable *, \
    /usr/bin/cscli explain *, \
    /usr/bin/cscli notifications list *, \
    /usr/bin/env TMPDIR\=/tmp /usr/bin/cscli notifications test *, \
    /usr/bin/cscli hub update, \
    /usr/bin/cscli hub upgrade, \
    /usr/bin/systemctl reload crowdsec
```

You can drop the lines for the features you do not use (for example, leave out `alerts flush` / `alerts delete` if you want a read-only dashboard).

## Security notes

- **There is no built-in authentication.** The dashboard can ban and unban IPs, delete alerts and install or remove hub items. Protect it with HTTP basic auth, a VPN, an IP allow-list or a reverse proxy login.
- All state-changing actions (flush, delete, ban, unban, allow, import, install, remove, ...) use POST requests with a CSRF token, and destructive ones ask for confirmation. Names, IPs, CIDR ranges and durations are validated and passed through `escapeshellarg`.
- Wildcards in sudoers rules match any arguments, so keep the rules limited to the commands above and never expose the dashboard to untrusted users.

## Notes

- `cscli alerts list` returns only 50 alerts by default. The Alerts page shows what `cscli` returns by default, while the dashboard requests all alerts (`-l 0`), which can be large on very busy instances.
- Log Sources come from `cscli metrics`, which needs the Prometheus endpoint of CrowdSec to be enabled (the default). The counters reset whenever CrowdSec restarts. A source with the status `no parser` is read, but none of its lines match a parser.
- The result of `cscli capi status` is cached for 5 minutes in `/tmp/crowdsec_dashboard_capi.json`.
- Top Probing Targets relies on the `http_path` meta field of HTTP-based scenarios. If your alerts do not contain it, the table stays empty.
- The simulation state is read directly from `/etc/crowdsec/simulation.yaml` (the path can be changed in `hub.php`); the file must be readable by the web server user. Changes need a CrowdSec reload.
- The online / delayed / offline thresholds of the Bouncers and Machines pages are the constants `ONLINE_SEC` and `STALE_SEC` at the top of `bouncers.php` and `machines.php`.
- `cscli explain` and `notifications test` run with a timeout (60 s / 30 s).
- Notification plugins run as the unprivileged `plugin_config` user (`nobody` by default). If `TMPDIR` points to a private directory such as `/tmp/user/0` (set by `libpam-tmpdir`), the plugin cannot create its socket and fails with `permission denied`. That is why the notification test goes through `env TMPDIR=/tmp`. In the sudoers rule the `=` has to be escaped as `\=`.
- JSON output differs slightly between `cscli` versions, so the pages accept several field names and both plain lists and wrapped objects (e.g. `{"scenarios": [...]}`).

## Troubleshooting

- **`sudo: a password is required` in a message box**: the sudoers rule for that command is missing or does not match. Test it as the web server user, for example `sudo -u www-data sudo -n /usr/bin/cscli bouncers list`.
- **An empty table**: run the same command in a shell (for example `sudo cscli machines list -o json`) and compare the field names with what the page expects.
- **CrowdSec does not start after editing a notification plugin**: a broken YAML file in `/etc/crowdsec/notifications/` stops the whole service. Check the configuration first with `TMPDIR=/tmp crowdsec -t`.
