# VunScan

**Inventory-driven vulnerability watch for infrastructure hardware.** You record what you run (model, firmware/OS version, quantity). Twice a day VunScan checks those versions against the public vulnerability feeds and emails the team when something new turns up. Your team then triages each finding in a web dashboard: *in progress*, *risk accepted (with expiry)*, *out of warranty / EOL*, *not affected*, and so on.

It does **not** connect to your devices. No agents, no credentials and no network scanning are involved, so thousands of assets don't mean thousands of integrations.

![Overview](docs/img/overview.png)

| Add from the dashboard (⌘K / Ctrl+K) | Finding detail & triage |
|---|---|
| ![Add sheet](docs/img/add-sheet.png) | ![Finding](docs/img/finding.png) |

| Sources & advisory feeds | Inventory |
|---|---|
| ![Sources](docs/img/sources.png) | ![Inventory](docs/img/inventory.png) |

| Sign-in | Email digest |
|---|---|
| ![Login](docs/img/login.png) | ![Email](docs/img/email.png) |

| Light appearance | Findings, light |
|---|---|
| ![Overview, light](docs/img/overview-light.png) | ![Findings, light](docs/img/findings-light.png) |

> Screenshots use synthetic demo data (`CVE-2099-*`, marked `[DEMO]`). They are not real vulnerabilities.

---

## How it works

```
 Inventory (you)            Public feeds (read-only)              VunScan (your Windows server)
 ───────────────            ────────────────────────              ─────────────────────────────
 MDS 9132T  NX-OS 9.4(2) ─┐  NVD CVE API  (affected versions) ─┐
 PowerStore  3.6.0.0      ├─ CISA KEV     (exploited in wild)  ├─► match ─► findings ─► dashboard + email
 ESXi 8.0 update3e        │  FIRST EPSS   (exploit likelihood) ─┘    (local, offline)
 ...                      ┘
```

1. **Each asset group** has one or more *product identifiers* in NVD's CPE naming, e.g. `o:cisco:nx-os` (software) and `h:cisco:mds_9132t` (hardware). Presets fill these in for you.
2. **A scan job** downloads every CVE that mentions those products, plus changes since the last run. It caches them in SQLite.
3. **The matcher** evaluates each CVE's NVD *applicability statement* (the AND/OR tree of affected version ranges and platforms) against your recorded version locally. This is the same method NVD and OWASP Dependency-Track use. It handles Cisco `9.4(2a)`, IMC `4.3(2.240002)`, Windows `10.0.17763.6893` and VMware `8.0 update3e` version styles.
4. **Every finding records how sure the match is:**
   - **Version match**: your version is inside an affected range.
   - **Platform unverified**: the software version matches, but the CVE only applies to some hardware models, and this asset has no hardware identifier. Add one and the scanner decides automatically.
   - **Version unknown**: no version is recorded, so the scanner can't check the range. These are flagged, never silently dropped.
   - **Keyword watch**: NVD hasn't analysed the CVE yet (common in 2024–2026). It mentions a product you watch, so a person needs to read it.
5. **Cisco's own answer (optional).** With free openVuln API credentials, each Cisco NX-OS, IOS, IOS XE, ASA, FTD, FMC or FXOS version is also checked against Cisco's PSIRT data. Cisco tests each release train itself, so this catches CVEs whose NVD ranges are missing or incomplete. A version Cisco lists as affected becomes a **Version match** that names the Cisco advisory, and Cisco's first fixed release becomes the "fixed in" hint. Cisco never removes a finding NVD made. If Cisco cannot be reached the scan still completes with a warning, and nothing Cisco reported earlier is closed. UCS Manager, CIMC and Intersight firmware are not covered by this API, so those stay with NVD and the Cisco advisory feed.
6. **Enrichment.** CISA KEV marks vulnerabilities that are actually being exploited. EPSS gives the probability of exploitation in the next 30 days. Each finding also gets a **"fixed in"** hint taken from the affected range, and a **due date** from a per-severity SLA. A CISA KEV due date wins when it is sooner.
7. **Email.** After each scan, if anything is new or newly exploited, one digest goes out, grouped by CVE and sorted with exploited and critical first. **A failed scan always sends an alert.**

### Adding things from the dashboard

Press **Add** in the sidebar, or **⌘K / Ctrl+K**, to open one sheet with three tabs:

- **Asset**: type a model ("9132T", "PowerStore", "ESXi") and pick the product type. Then enter version and quantity; the identifiers are filled in for you.
- **Product type**: teach VunScan a product it has no preset for, for example a NVIDIA BlueField or a new Cisco model. Search NVD's product dictionary, tick the identifiers, and add watch keywords. The new type then appears in the Asset search.
- **Advisory feed**: add a vendor RSS/Atom feed. VunScan fetches it once before saving, so you can't add a URL that doesn't work.

### Which URLs to watch

NVD is the core source: every vendor's CVEs end up there, with machine-readable version ranges. Vendor feeds are an **early-warning layer**, because they publish days or weeks before NVD finishes its analysis. Each feed item is matched against your inventory by model, product and keyword. Matches appear on the dashboard and in the email.

| Vendor | Feed | Status |
|---|---|---|
| Cisco | `https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml` | **built in**, enabled by default |
| CISA advisories | `https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml` | optional; check the URL on cisa.gov before adding |
| Broadcom / VMware | no public feed; VMSA notices go out by email only | NVD + keywords cover it; subscribe the team mailbox on the Broadcom support portal |
| NVIDIA | publishes on its product-security page and as CSAF on GitHub, with no RSS | NVD + keywords |
| Dell (PowerStore, Unity, Avamar), HPE, Nasuni | no public feed | NVD + keywords |

The first fetch of a new feed is treated as a **baseline**: old items are stored but not emailed, so adding a feed doesn't flood the inbox. A feed that can't be fetched or parsed is a **warning**: the scan still completes (vendor feeds add information; NVD and KEV decide the findings), and the problem is shown on the feed, on the Scans page and in that scan's email.

### Failing loudly

A scan either completes or is marked **FAILED**, for example when NVD or CISA KEV can't be reached, the API is rate-limited, or the inventory is empty. Optional sources (EPSS scores and vendor advisory feeds) are different: if one fails, the scan completes with a **warning** shown on the Scans page and in the email. A failed scan opens and closes nothing, so partial data can never hide a finding. You get a failure email. The scheduled task's *Last Run Result* shows `0x1`, and the dashboard shows a red banner. The dashboard also shows a warning when no scan has succeeded for 26 hours, which catches a stopped scheduled task.

To be told when VunScan itself is down, point Site24x7 (or any monitor) at **`/healthz`**. It answers 200 only when scans and email are working, and 503 with the reason otherwise. See [docs/MONITORING.md](docs/MONITORING.md).

### Workflow (modelled on DefectDojo / Dependency-Track / CISA VEX)

| Status | Meaning | Rules |
|---|---|---|
| New | Found by a scan | |
| Under review | Someone is checking applicability | |
| Remediation in progress | Patch/upgrade planned | owner + ticket fields |
| Mitigated | Compensating control in place | note required |
| Risk accepted | Accepted by a named person | justification + expiry (max 1 year) required; returns to review on expiry |
| Out of warranty / EOL | No vendor fix coming | track replacement |
| Not affected | False positive / feature not used | note required; **stays suppressed** on future scans |
| Resolved | Fixed | set **automatically** when the recorded version no longer matches; **reopens** if it matches again |

Every change is written to a per-finding history together with the user's name.

### Privacy: what leaves the server

There is no SaaS and nothing to install on devices. The only outbound calls are HTTPS requests during a scan:

| Host | Sent | Purpose |
|---|---|---|
| `services.nvd.nist.gov` | product names (`cisco:nx-os`) and watch keywords | CVE records |
| `www.cisa.gov` | nothing (downloads one public JSON file) | Known Exploited Vulnerabilities |
| `api.first.org` | CVE IDs | EPSS scores. Turn off with `use_epss = false` |
| `api.osv.dev` | names and versions of VunScan's own Python packages (`jinja2 3.1.6`) | advisories for VunScan itself. Turn off with `self_monitor = false` |
| `id.cisco.com`, `apix.cisco.com` (only with openVuln credentials) | OS type, version and platform family (`nxos 9.4(2a) MDS9000`) | Cisco's affected-version answer |
| `sec.cloudapps.cisco.com` and any feed you add | nothing (downloads the public feed) | vendor advisories |

Asset names, hostnames, serials, IPs and locations never leave the server. The web UI uses no CDNs or external fonts.

### VunScan watches itself

A scanner is software too, so it is in the risk register. Every scan adds or updates one inventory row, **VunScan server (this app)**, marked *self · auto*, and checks:

- the Python runtime against NVD (`cpe:…:python:python:3.12.x`),
- on Windows, the server's own build (`10.0.17763.xxxx` → Windows Server 2019) against NVD,
- every installed Python package against [OSV.dev](https://osv.dev) (GitHub advisories for PyPI).

The results are normal findings, with SLA, triage, history and the e-mail digest. If OSV can't be reached, the scan fails loudly like any other source. Deactivating the row pauses it; a deleted row comes back on the next scan. `self_monitor = false` turns the whole thing off.

### Design

The UI follows Apple's Human Interface Guidelines in **light and dark** appearance. It follows the operating system's appearance setting; there is no separate switch in the app, as the HIG recommends. It uses Apple's system colour hues, a translucent sidebar, large titles, inset grouped lists, segmented controls and sheets. A finding opens on its own page; there are no side panels. Versions, CVE IDs and identifiers are set in a monospace face, so they read like command-line output.

Glass is used only where the HIG puts it, on navigation and controls: the sidebar, the floating bulk bar and sheets, over a soft ambient light. Content stays on solid cards so it reads cleanly. It's all plain CSS, so nothing is loaded from outside. If the OS is set to *Reduce transparency* or *Increase contrast*, every surface turns solid.

All text meets 4.5:1 contrast (3:1 for large text), and every field and checkbox edge meets 3:1, in light and dark mode. `scripts/ui-check.js` measures this on the rendered pages. Every design decision, the guideline behind it and how conflicts are settled are listed in [`docs/DESIGN.md`](docs/DESIGN.md).

Everything visual is defined once, as tokens at the top of `vunscan/static/app.css`: colors (`light-dark()` pairs), type scale, spacing, radii, control heights and motion. Templates use classes only; there are no inline styles or scripts. Tables mark their columns by priority, so lower-priority columns drop out on laptops, and on phones the tables become list rows.

It uses SF Pro and SF Mono where available (macOS). Everywhere else it uses the bundled **Inter** and **JetBrains Mono** (SIL Open Font License, in `vunscan/static/fonts/`), so nothing is loaded from the internet.

---

## Install on Windows Server

Plan about 30 minutes. You need:

- Windows Server 2016 or newer, and an administrator account on it.
- **Python 3.11 or newer**, from python.org, installed *for all users* with *Add to PATH* ticked.
- Outbound HTTPS from the server to `services.nvd.nist.gov`, `www.cisa.gov` and `api.first.org` (directly or through your proxy). For the installer, also `pypi.org` and `files.pythonhosted.org`, or use the offline wheels below.
- An SMTP relay that accepts mail from the server, and the address(es) the team reads.

### 1. Run the installer

Copy the repository folder to the server, open **PowerShell as Administrator** in it and run:

```powershell
.\scripts\install-windows.ps1 -InstallDir C:\VunScan -Port 8080 -ScanTimes 06:30,14:30
```

It prints the **first sign-in** once at the end: name `admin` and a password (also in `config.toml`). Copy it now, or choose your own with `-UiPassword`.

What the installer does:

- creates `C:\VunScan` and locks it down **before** copying files in: owner Administrators, full control for SYSTEM and Administrators, read-only for the service account, write access only to `data\` and `logs\`
- creates a Python virtual environment in `C:\VunScan\.venv` and installs the packages with `pip --require-hashes`, so every package is checked against the SHA-256 in `requirements.txt`
- writes `config.toml` with a random cookie-signing key and the first `admin` password (it never overwrites an existing one)
- puts `vunscan.cmd` in the folder, so server commands work from any folder: `C:\VunScan\vunscan check`
- registers two **Scheduled Tasks** under `\VunScan\`, run as the built-in low-privilege **NETWORK SERVICE** account (not SYSTEM):
  - `VunScan Web`: the dashboard. It starts at boot and restarts within a minute if it stops.
  - `VunScan Scan`: `python -m vunscan scan`, daily at each `-ScanTimes` entry. *Last Run Result* 0 = ok, 1 = scan failed, 2 = another scan was already running, 3 = scan ok but email failed.
- opens the port in Windows Firewall for the **Domain** profile only

No internet for pip on the server? On a connected machine with the same Python version, run `pip download --require-hashes -r requirements.txt -d wheels --platform win_amd64 --python-version 3.11 --only-binary=:all:` (use the server's version), copy the `wheels` folder over, and add `-WheelDir .\wheels` to the command above.

### 2. Set up email (and a proxy, if you have one)

Open `C:\VunScan\config.toml` in Notepad. Each setting is explained in the file. At least set, under `[email]`:

```toml
smtp_host = "smtp.corp.example"     # your relay
smtp_port = 25
from = "vunscan@corp.example"
to = ["infra-team@corp.example"]
```

Also worth setting:

- `nvd_api_key` under `[scan]`: [free from NVD](https://nvd.nist.gov/developers/request-an-api-key), makes scans about 10× faster.
- `proxy` (and `ca_bundle` if the proxy inspects TLS), if the server reaches the internet through one.
- `base_url`: the address people type, for example `http://vunscan.corp.example:8080`. Links in emails use it.

Save it as UTF-8 (Notepad's default), then in **Task Scheduler › Task Scheduler Library › VunScan** right-click **VunScan Web › End**, then **Run**, so it reads the new settings.

### 3. Check the connections

```powershell
C:\VunScan\.venv\Scripts\python -m vunscan --config C:\VunScan\config.toml check
```

Every line should say OK. If NVD, KEV or EPSS fails, the proxy or firewall is blocking it. Fix that before going on: a scan that cannot reach NVD or KEV is marked failed and changes nothing. If EPSS or Cisco fails, scans still complete, with a warning. The Cisco line only appears when openVuln credentials are set.

### 4. Sign in and follow "Get started"

Open `http://<server>:8080` in a browser and sign in as `admin` with the password from the installer. Then:

- **People** (sidebar): add everyone who needs access, each with their own name. VunScan makes up a password and shows it once; pass it on. **Editors** can change everything. **Viewers** (for example, the client's staff) can see everything and change nothing.
- **Your name** (bottom of the sidebar): change your own password. Rename yourself by adding an account with your real name, signing in with it, and turning `admin` off.

The Overview shows a four-step checklist:

1. **Add your inventory.** **Inventory › Import…** takes your Excel workbook (`.xlsx`) or a CSV and shows what will happen to every row before anything is saved. **Download the Excel template** there gives the columns and a help sheet. Details, including how Excel's number and date quirks are handled: [docs/IMPORT.md](docs/IMPORT.md).
2. **Fill in firmware versions.** Without a version, matches stay "version unknown". Fill the version column in Excel and import again: rows update in place, nothing is duplicated.
3. **Run the first scan.** **Scans › Scan Now**. The first one downloads the full history for each product: a few minutes without an API key. Later scans only fetch changes, and run on their own at the scheduled times.
4. **Set up email.** **Settings › Send Test Email** checks delivery to the team.

### 5. Monitor it

VunScan cannot email you if the server itself is off, so let your monitoring watch `http://<server>:8080/healthz`: it answers 200 when all is well and 503 with the reason when not. Step-by-step setup for Site24x7: [docs/MONITORING.md](docs/MONITORING.md).

### Backup, upgrade, uninstall

- **Backup:** the first scan each day writes a checked, consistent copy of the database to `C:\VunScan\data\backups\` and keeps the last 14 (`backup_dir`, `backup_keep` in `config.toml`). Run `python -m vunscan backup` for one now. These copies are on the same disk, so also copy that folder and `config.toml` off the server with your usual file backup. To restore, stop **VunScan Web**, copy a backup over `data\vunscan.db`, and start it again.
- **Upgrade:** copy the new version's folder to the server and run the same installer command again. It stops the running tasks, replaces the program files, keeps `config.toml` and `data\`, and starts the web task again. *Upgrading from the shared-password version:* the old team password becomes the password of a new `admin` account; sign in as `admin` and add everyone on the People page.
- **Uninstall:** `.\scripts\uninstall-windows.ps1` (as Administrator) removes the tasks and the firewall rule and keeps your data.

### If something is wrong

| What you see | What to do |
|---|---|
| The page doesn't load | Task Scheduler › VunScan › **VunScan Web**: is it *Running*? If not, run it and look at *Last Run Result*. From the server itself, try `http://localhost:8080/healthz`. From another machine, check the firewall rule (Domain profile only). |
| A red "The last scan failed" message | Click **See what went wrong**: the scan log names the source that could not be reached. Usually proxy or firewall; run `check` from step 3. |
| "Email is not being sent" message | Settings › **Send Test Email** shows the SMTP error. Check `smtp_host`, port, and whether the relay accepts mail from this server. |
| Findings say "version unknown" | Add the version for that asset group (Inventory, or import again). |
| Scans don't run on schedule | Task Scheduler › **VunScan Scan** › *Last Run Result* and *History*. The server must be on at the scan times; missed runs start when it comes back. |
| Someone forgot their password | An editor opens **People › Reset Password** and passes on the new one. |
| Nobody can sign in (every editor locked out) | On the server, as an administrator: `C:\VunScan\vunscan user reset-password admin` (or any account name; `C:\VunScan\vunscan user list` shows them). It prints which database it changed, turns the account back on if it was off, and signs that account out everywhere. Add `--generate` to have it make up the password. |

## Inventory

Group identical devices into one row (same model and same firmware), with a quantity. **Import** needs only `vendor` or `model` (plus `version` and `quantity`). Product identifiers are filled in from presets, repeated rows are merged, and importing again updates groups instead of duplicating them. **Inventory → Import → Download the Excel template** gives the columns with a help sheet. [`inventory-sample.csv`](inventory-sample.csv) holds the initial device list, grouped, with the versions left blank to fill in. Details: [docs/IMPORT.md](docs/IMPORT.md).

| Preset | Identifiers | Version format |
|---|---|---|
| Cisco MDS 9132T etc. | `o:cisco:nx-os` + `h:cisco:mds_9132t` | `9.4(2a)` |
| Cisco UCS C-Series (C220/C240 M5–M8) | `a:cisco:integrated_management_controller` | CIMC `4.3(2.240002)` |
| Cisco UCS FI 6454 | `a:cisco:unified_computing_system`, `a:cisco:ucs_manager` | `4.3(4c)` |
| Cisco UCSX-S9108 | `a:cisco:intersight_managed_mode` + keywords | |
| Dell PowerStore | `o:dell:powerstoreos` | `4.1.0.0` |
| Dell Unity | `o:dell:unity_operating_environment` (+ legacy `emc:`) | |
| Dell VNX / CX4 (EOL) | keywords only | |
| HPE ProLiant Gen9 / Gen10 | iLO 4 / iLO 5 firmware + hardware | `2.82` |
| VMware ESXi / vCenter | `o:vmware:esxi`, `a:vmware:vcenter_server` | version `8.0` + update `update3e` |
| VMware Cloud Foundation | `a:vmware:cloud_foundation` | `5.2.1` |
| Windows / Hyper-V Server 2016 / 2019 | `o:microsoft:windows_server_2016/2019` | full build `10.0.17763.6893` (`winver`) |
| Nasuni, Avamar | keywords (+ `a:dell:avamar_server`) | |

The CPE names come from NVD's dictionary. Use **Find CPE** on the asset form to search NVD live and verify or add identifiers, for example for NVIDIA products: GPU driver, vGPU, BlueField and DGX each have their own identifier.

**Keep versions current.** Every row shows when its version was last confirmed. Editing a row, importing it again, or **Still Accurate** on its page counts as a check. Rows nobody has checked for `review_days` (default 180) get a **check version** badge, and Inventory says how many there are. A stale version is the most common source of wrong findings, in any tool.

**Accuracy tips:** add the hardware identifier wherever a preset offers one. For VMware, record the *update* (`update3e`), not just `8.0`. For Windows, record the full build including the revision number.

## Configuration

See [`config.example.toml`](config.example.toml). Main settings: SMTP (`smtp_host`, `starttls`/`ssl`, optional login), `send_when = "new" | "always"`, `min_severity`, per-severity SLA days, optional Cisco openVuln credentials (`cisco_client_id`/`cisco_client_secret`), `proxy`, `ca_bundle` (for TLS-inspecting proxies), `review_days`, and HTTPS (below). The app **refuses to start** with the placeholder `secret_key`, or when there is no account and no first `password` to create one from.

**Who can reach it:** with `host = "0.0.0.0"`, anyone on the network who can reach the server's port sees the sign-in page; the installer opens the port for the Windows **domain** network profile only. Nothing is reachable from the internet unless your network routes it there.

**Sign-in:** everyone has their own account (People page). Passwords are stored only as salted scrypt hashes. Locked out: `vunscan user reset-password <name>` on the server, see [If something is wrong](#if-something-is-wrong). Why not Windows/AD sign-in: it would need IIS in front with extra modules (stock IIS URL Rewrite runs before Windows authentication, so it cannot pass the user on), it would leave out people who are not in your domain (such as a client's staff), and AD would own the passwords, so you could not reset access from the server.

### HTTPS

Without HTTPS, passwords and findings cross your network unencrypted. To turn it on:

1. Get a certificate for the name people type (for example `vunscan.corp.local`) from your internal certificate authority (AD CS): on the server, **certlm.msc › Personal › Certificates › All Tasks › Request New Certificate**, *Web Server* template (or ask whoever runs your CA). Domain-joined PCs already trust it. A client's laptop that is not in your domain shows a warning until it trusts your CA.
2. Export it **with the private key** as a `.pfx` with a password (**All Tasks › Export**), and save it in `C:\VunScan\certs\`.
3. In `config.toml` under `[app]`: `tls_cert = 'C:\VunScan\certs\vunscan.pfx'`, `tls_password = "…"` (or the environment variable `VUNSCAN_TLS_PASSWORD`), and change `base_url` to `https://…`. PEM files work too: `tls_cert` + `tls_key`.
4. Restart **VunScan Web**. Sign-in cookies are then marked `Secure`. Certificates expire (often after a year or two): put the renewal date in your calendar, then repeat steps 1–2 and restart.

## Security

Built to pass a client security review. The full component list and licenses are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

| Area | Control |
|---|---|
| Supply chain | Exact versions with SHA-256 hashes (`pip --require-hashes`). `pip-audit` found no known vulnerabilities at release. All licenses are permissive (MIT / BSD / Apache-2.0 / PSF / MPL-2.0 / OFL). |
| Telemetry | None. FastAPI's OpenTelemetry hooks are switched off in code. There are no CDNs, analytics or web fonts from the internet. |
| Sign-in | Named accounts with salted scrypt password hashes (Python standard library). Editor and viewer roles, enforced on the server for every request, not only by hiding buttons. A wrong name and a wrong password give the same answer and take the same time. 5 wrong passwords from one address lock it out for 15 minutes, and 30 from all addresses together hold back every address that has failed. The cookie is HMAC-SHA256 signed over the account, the sign-in time and the account's password hash: it expires after 7 days on the server, and a password change, reset or turned-off account signs that person out everywhere. HttpOnly, SameSite=Lax, `Secure` with HTTPS. Generated passwords are shown once and never put in a URL, log or email. Recovery needs administrator access to the server. |
| CSRF | Every POST/DELETE must carry an `Origin`/`Referer` from this app. Sign-out is a POST. |
| XSS / clickjacking | Jinja autoescaping, a strict Content-Security-Policy (`script-src 'self'; style-src 'self'`, no inline scripts or styles), `frame-ancestors 'none'`, `nosniff`. Links from feeds and NVD are limited to http(s). |
| SSRF | Feed URLs must be public `https://`. Every redirect hop is re-checked, and private, loopback, link-local and reserved addresses are refused. Fetches are capped at 8 MB, and errors are not echoed back. |
| XML | Feeds with a DOCTYPE or entity declaration are rejected. ElementTree never resolves external entities. |
| Exports | CSV cells starting with `= + - @` are prefixed with `'`, so they can't run as formulas in Excel. |
| Host | Runs as NETWORK SERVICE with write access only to `data\` and `logs\`. The firewall rule covers the Domain profile only. |
| HTTPS | Built in (`tls_cert`), off until you add a certificate. See [HTTPS](#https). |
| Not yet | Finer roles (for example, only named approvers may accept a risk). No multi-factor sign-in and no AD/SSO. |

This product uses the NVD API but is not endorsed or certified by the NVD.

## Development

```bash
pip install --require-hashes -r requirements.txt && pip install pytest
python -m pytest -q                                    # matcher, scan, import, security, health and CSS-token tests (offline)
python scripts/demo.py --stress && python -m vunscan --config demo.toml serve   # demo UI on :8080, with extreme data
node scripts/ui-check.js --shots shots/                # contrast + layout on every page, light and dark, 5 sizes (Node + Playwright)
```

Code layout: `vunscan/cpe.py` (applicability evaluation), `versions.py` (version comparison), `scanner.py` (scan job), `sources/feeds.py` (NVD/KEV/EPSS), `sources/advisories.py` (RSS/Atom feeds), `catalog.py` (presets + custom product types), `notifier.py` + `templates/email*.html` (email), `web.py` + `templates/` + `static/` (UI).

## Why not an existing tool?

| Tool | Good at | Why it isn't enough here |
|---|---|---|
| Nessus / OpenVAS / Qualys | network scanning | needs network reach and credentials for every device |
| OpenCVE | vendor/product subscriptions + email | no version matching, no triage workflow |
| OWASP Dependency-Track | CPE matching + analysis states | built for software SBOMs; heavy Java stack; awkward for hardware fleets |
| DefectDojo | triage of findings from other scanners | finds nothing by itself |
| Defender VM firmware assessment | firmware on Windows endpoints | needs a licence and an agent; Dell/HP/Lenovo endpoints only |

VunScan borrows the matching approach from Dependency-Track, the "watch a vendor/product" idea from OpenCVE, and the finding states and expiring risk acceptances from DefectDojo, in a small app with no dependencies that runs on Windows.

## Roadmap ideas

- **Approver role:** only named people may set *risk accepted*.
- End-of-life dates from endoflife.date
- Microsoft Teams webhook for alerts
- Per-team email routing based on asset owner
