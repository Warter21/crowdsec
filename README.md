# CrowdSec PHP Dashboard

A lightweight, single-folder PHP web dashboard for [CrowdSec](https://www.crowdsec.net/). It talks to the local `cscli` binary, so no database, no framework and no extra dependencies are needed.

> Unofficial community project, not affiliated with CrowdSec.

## Pages

| File | Description |
|------|-------------|
| `index.php` | Overview dashboard |
| `alerts.php` | Alert list with search, flush and delete |
| `decisions.php` | Active decisions with manual ban / unban |
| `scenarios.php` | Installed scenarios with hub management |
| `allowlists.php` | Allowlist management (IPs and ranges CrowdSec should never block) |
| `bouncers.php` | Registered bouncers with health status, add / delete / prune |

### 📊 Dashboard (`index.php`)

Stat cards:

- 📈 **Last 24h Trend**: alerts in the last 24 hours, change vs. the previous 24 hours, and an hourly sparkline
- 🔨 **Last Decision**: the newest decision (IP, type, scenario, duration)
- 🚨 **Active Alerts**
- 🛡 **Active Decisions**
- 🔥 **Top Scenario**
- 🌐 **Unique Sources**

Top 5 tables:

- 🔥 Top Scenarios
- 🚨 Latest Alerts
- 🌍 Top Countries
- 🏢 Most Active ASN
- 🦠 Top CVEs (extracted from scenario names)
- 🎯 Top Probing Targets (most requested `http_path` values in the last 24h)

The page refreshes itself every 60 seconds.

### 🚨 Alerts (`alerts.php`)

- Full alert list with free-text search
- **Flush** button (`cscli alerts flush`)
- **Delete** button (`cscli alerts delete --all`)

### 🛡 Decisions (`decisions.php`)

- Live list of active decisions (auto-refresh every 10 seconds)
- Manual ban for an IP or a CIDR range, with custom reason and duration
- One-click **Unban**
- **Import** decisions from a file (plain IP/CIDR list, CSV or JSON). Plain lists are cleaned first: comments and invalid lines are skipped, and IPs and ranges are imported separately

### 🧩 Scenarios (`scenarios.php`)

- List of installed scenarios with version, status and description
- **Hub Update** (`cscli hub update`) and **Upgrade All** (`cscli hub upgrade`)
- **Reload CrowdSec** button to apply changes
- **Install** a scenario by name (with autocomplete from the hub)
- **Upgrade** and **Remove** buttons on every row

### ✅ Allowlists (`allowlists.php`)

- All allowlists with their entries (value, comment, expiration, creation time)
- Create and delete allowlists
- Add entries (IP or CIDR) with an optional expiration (e.g. `7d`) and comment, and remove them
- **Check** whether an IP or range is already allowlisted
- Console-managed allowlists are shown as read-only

Requires a CrowdSec version that ships `cscli allowlists`.

### 🔌 Bouncers (`bouncers.php`)

- All registered bouncers with type, version, IP, auth type, creation time and last pull
- Health status per bouncer based on the last pull (online < 5 min, delayed < 1 h, otherwise offline) and an overall health color on the summary card
- **Add** a bouncer (the API key is displayed once, right after adding)
- **Delete** a single bouncer and **Prune** bouncers that have not pulled for a given time
- The page refreshes itself every 30 seconds, except while a form is in use or a message is shown

## Requirements

- PHP 8.0 or newer (with the `mbstring` extension)
- A web server running PHP (Apache, nginx + PHP-FPM, ...)
- CrowdSec with `cscli` available on the same machine
- Internet access in the browser (Bootstrap is loaded from a CDN)

## Sudoers

The web server user has to be allowed to run a few `cscli` commands through `sudo`, because the pages call `sudo cscli ...`. Create a dedicated file with `visudo` and adjust the user name (`www-data` on Debian/Ubuntu) and the binary paths (check with `which cscli systemctl`):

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
    /usr/bin/cscli hub update, \
    /usr/bin/cscli hub upgrade, \
    /usr/bin/systemctl reload crowdsec
```

You can drop the lines for the features you do not use (for example, leave out `alerts flush` / `alerts delete` if you want a read-only dashboard).

## Security notes

- **There is no built-in authentication.** The dashboard can ban and unban IPs, delete alerts and install or remove hub items. Protect it with HTTP basic auth, a VPN, an IP allow-list or a reverse proxy login.
- All state-changing actions (flush, delete, ban, unban, import, install, remove, ...) use POST requests with a CSRF token, and destructive ones ask for confirmation. Scenario names and IP/CIDR values are validated and passed through `escapeshellarg`.
- Wildcards in sudoers rules match any arguments, so keep the rules limited to the commands above and never expose the dashboard to untrusted users.

## Notes

- `cscli alerts list` returns only 50 alerts by default. The dashboard requests all alerts (`-l 0`), which can be large on very busy instances.
- Top Probing Targets relies on the `http_path` meta field of HTTP-based scenarios. If your alerts do not contain it, the table stays empty.
- JSON output differs slightly between `cscli` versions. The scenarios page handles both a plain list and a `{"scenarios": [...]}` object.
