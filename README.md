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
7. **Email.** After each scan, if anything is new or newly exploited, one digest goes out, grouped by CVE and sorted with exploited and critical first. The first 25 get full details and every other new CVE gets a line, so nothing is left out. When assets with one CVE need different fixes (different firmware trains), each asset shows its own fix instead of one "upgrade to" line. If the mail relay refuses some recipients, the others still get it and the Scans page, the dashboard and `/healthz` report the failure. **A failed scan always sends an alert.**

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
| Dell, HPE, Nasuni, Synology, QNAP, Brocade, Rubrik, Zerto, Omnissa | none built in | NVD + keywords; add a vendor feed under Sources if the vendor publishes one |

The first fetch of a new feed is treated as a **baseline**: old items are stored but not emailed, so adding a feed doesn't flood the inbox. A feed that can't be fetched or parsed is a **warning**: the scan still completes (vendor feeds add information; NVD and KEV decide the findings), and the problem is shown on the feed, on the Scans page and in that scan's email.

### Failing loudly

A scan either completes or is marked **FAILED**, for example when NVD can't be reached, the API is rate-limited, or the inventory is empty. NVD is the only source a scan can't do without. The others (CISA KEV, EPSS scores, Cisco openVuln, OSV and vendor advisory feeds) are extras: if one fails, the scan completes with a **warning** shown on the Scans page and in the email, and what that source said last time stays in place (known-exploited flags, scores, Cisco's and OSV's findings). When the same source fails on three scans in a row, `/healthz` reports it. A failed scan opens and closes nothing, so partial data can never hide a finding. You get a failure email. The scheduled task's *Last Run Result* shows `0x1`, and the dashboard shows a red banner. The dashboard also shows a warning when no scan has succeeded for 26 hours, which catches a stopped scheduled task.

To be told when VunScan itself is down, point Site24x7 (or any monitor) at **`/healthz`**. It answers 200 only when scans and email are working, and 503 with the reason otherwise. See [docs/MONITORING.md](docs/MONITORING.md).

### Workflow (modelled on DefectDojo / Dependency-Track / CISA VEX)

| Status | Meaning | Rules |
|---|---|---|
| New | Found by a scan | |
| Under review | Someone is checking applicability | |
| Fix in progress | Patch/upgrade planned | owner + ticket fields |
| Mitigated | Compensating control in place | note required |
| Risk accepted | Accepted by a named person | justification + expiry (max 1 year) required; returns to review on expiry |
| Out of warranty / EOL | No vendor fix coming | track replacement |
| Not affected | False positive / feature not used | note required; **stays suppressed** on future scans |
| Resolved | Fixed | set **automatically** when the recorded version no longer matches; **reopens as New** if it matches again (a decision about one firmware is not a decision about the next). A group switched off and on again keeps its decisions. |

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

The results are normal findings, with SLA, triage, history and the e-mail digest. If OSV can't be reached, the scan carries on with a warning and VunScan's own findings stay as they were. Deactivating the row pauses it; a deleted row comes back on the next scan. `self_monitor = false` turns the whole thing off.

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
- **The latest Python 3** (3.15 at the time of writing; 3.11 or newer works) from python.org, installed with **Install for all users** and **Add python.exe to PATH** ticked. A per-user or Microsoft Store Python does not work: the service account cannot run it, and the installer stops with that message. Use the newest release of a Python that still gets Windows installers: older branches (3.13 and earlier) get security fixes as source code only, and the installer says so. The installer also prints the Python, SQLite and OpenSSL it will run on (`vunscan.cmd runtime` shows them later); it warns when the SQLite inside Python has the [WAL-reset bug](https://sqlite.org/wal.html#the_wal_reset_bug), a rare database corruption when two processes write at once, as the web and scan tasks do (fixed in SQLite 3.51.3, 3.50.7 and 3.44.6).
- Outbound HTTPS from the server to `services.nvd.nist.gov`, `www.cisa.gov` and `api.first.org` (directly or through your proxy). For the installer, also `pypi.org` and `files.pythonhosted.org`, or use the offline wheels below.
- An SMTP relay that accepts mail from the server, and the address(es) the team reads.
- For the people using it: a current Edge, Chrome, Firefox or Safari (Edge/Chrome 123, Firefox 120, Safari 17.5 or newer). Older browsers show the pages without colours.

### 1. Run the installer

Copy the repository folder to the server. Open **PowerShell as Administrator** (right-click › *Run as administrator*) in that folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows.ps1 -ScanTimes 06:30,14:30
```

(`-ExecutionPolicy Bypass` applies to this one command only. It is needed because Windows blocks scripts from a downloaded zip by default.)

At the end it prints the **first sign-in** once: name `admin` and a password. Copy it now. It is stored only as a hash in the database, never in a file. To choose the password yourself, add `-UiPassword '...'`.

| Option | Default | |
|---|---|---|
| `-InstallDir` | `C:\VunScan` | |
| `-Port` | 8080 (on upgrade: the port in `config.toml`) | |
| `-ScanTimes` | 06:30, 14:30 (on upgrade: the times in `config.toml`) | Server's local time. |
| `-AllowFrom` | anyone on the network | Firewall: only these addresses or ranges may connect, e.g. `-AllowFrom 10.20.0.0/16,10.30.5.12` |
| `-FirewallProfile` | `Domain` | The installer warns if the server's network is a different profile (then nobody else can connect). |
| `-NoFirewall` | | Leave the firewall alone. |
| `-WheelDir` | | Offline install, see below. |

What the installer does:

- creates `C:\VunScan` and locks it down **before** copying files in: owner Administrators, full control for SYSTEM and Administrators, read-only for the service account, write access only to `data\` and `logs\`. If the folder exists and belongs to someone else, it stops.
- builds a new Python environment next to the running one (`.venv-new`) with `pip --require-hashes --only-binary=:all:`: every package is checked against the SHA-256 in `requirements.txt` and nothing is compiled. If that fails, nothing installed has changed.
- on an upgrade, backs up the database first, stops both tasks, and moves the old program files to `previous\`
- writes `config.toml` once, with a random cookie-signing key. On later runs it only changes the port and scan times, and only when you pass `-Port` or `-ScanTimes`.
- creates the first account, `admin`, when there is none
- puts `vunscan.cmd` in the folder, so server commands are `C:\VunScan\vunscan check`, `C:\VunScan\vunscan user list`, and so on
- registers two **Scheduled Tasks** under `\VunScan\`, run as the built-in low-privilege **NETWORK SERVICE** account (not SYSTEM). Their output goes to `C:\VunScan\logs\` (Task Scheduler keeps none):
  - `VunScan Web`: the web UI. It starts at boot and is started again within 5 minutes if it stops. Log: `logs\web.log`.
  - `VunScan Scan`: the scan, daily at each `-ScanTimes` entry, stopped if it runs over 4 hours. Log: `logs\scan.log`. *Last Run Result* 0 = ok, 1 = scan failed, 2 = another scan was already running, 3 = scan ok but email failed.
- opens the port in Windows Firewall for the chosen profile (and addresses)
- starts the web UI and waits until it answers. If it doesn't, it shows the end of `logs\web.log`.

**No internet for pip on the server?** On a connected machine, run `pip download --require-hashes -r requirements.txt -d wheels --platform win_amd64 --python-version 3.12 --only-binary=:all:` (use the server's Python version), copy the `wheels` folder over, and add `-WheelDir .\wheels`. **Behind a proxy?** Run `$env:HTTPS_PROXY = 'http://proxy.corp.example:8080'` in the same window first.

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
- `proxy` (and `ca_bundle` if the proxy inspects TLS), if the server reaches the internet through one. The Windows certificate store is trusted already, so a corporate CA installed there needs no `ca_bundle`.
- `base_url`: the address people type, for example `http://vunscan.corp.example:8080`. Links in emails use it.

Windows paths in the file: use single quotes (`'C:\VunScan\certs\x.pfx'`) or double backslashes. Save as UTF-8 (Notepad's default). Then restart the web UI so it reads the new settings:

```powershell
Stop-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'; Start-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'
```

If the file has a mistake, the web UI doesn't start and `logs\web.log` says which line.

### 3. Check the connections

```powershell
C:\VunScan\vunscan check
```

The first line shows the Python, SQLite and OpenSSL in use, with a warning if SQLite needs updating. Each feed line should say `reachable`. If one fails, the proxy or firewall is blocking it. Fix that before going on: a scan that cannot reach NVD is marked failed and changes nothing. If KEV, EPSS or Cisco fails, scans still complete, with a warning. The Cisco line only appears when openVuln credentials are set.

### 4. Sign in and follow "Get started"

Open `http://<server>:8080` in a browser and sign in as `admin` with the password from the installer. Then:

- **People** (sidebar): add everyone who needs access, each with their own name. VunScan makes up a password and shows it once; pass it on. Pick a role for each:

  | | Viewer | Operator | Admin |
  |---|---|---|---|
  | See everything, export | ✓ | ✓ | ✓ |
  | Run scans, add/edit/import inventory, triage findings (owner, ticket, every status except *Risk accepted*), dismiss advisories | | ✓ | ✓ |
  | Accept a risk (hides a finding until a date), or change or end an acceptance | | | ✓ |
  | People, advisory feeds, deleting asset groups and product types | | | ✓ |

  Keep **Admin** for yourself (and a deputy, so you are not the only way back in). Give the team **Operator**. Clients' staff get **Viewer**. Upgrading from a version with "editors": every editor becomes an admin, so nobody loses access; change the others to Operator on the People page.
- **Sign Out** ends your session on the server as well, on every browser you were signed in on.
- A sign-in lasts a working day (`session_hours`, default 12) and ends sooner after `idle_minutes` (default 120) without opening a page.
- **Your name** (bottom of the sidebar): change your own password. Rename yourself by adding an account with your real name, signing in with it, and turning `admin` off.

The Overview shows a four-step checklist:

1. **Add your inventory.** **Inventory › Import…** takes your Excel workbook (`.xlsx`) or a CSV and shows what will happen to every row before anything is saved. **Download the Excel template** there gives the columns and a help sheet. Details, including how Excel's number and date quirks are handled: [docs/IMPORT.md](docs/IMPORT.md).
2. **Fill in firmware versions.** Without a version, matches stay "version unknown". Fill the version column in Excel and import again: rows update in place, nothing is duplicated.
3. **Run the first scan.** **Scans › Scan Now**. The first one downloads the full history for each product: a few minutes without an API key. Later scans only fetch changes, and run on their own at the scheduled times.
4. **Set up email.** **Settings › Send Test Email** checks delivery to the team.

### 5. Monitor it

VunScan cannot email you if the server itself is off, so let your monitoring watch `http://<server>:8080/healthz`: it answers 200 when all is well and 503 with the reason when not (failed or overdue scans, email failing, no recent backup, certificate about to expire). Step-by-step setup for Site24x7: [docs/MONITORING.md](docs/MONITORING.md).

### Backup and restore

The first scan each day writes a checked, consistent copy of the database to `C:\VunScan\data\backups\vunscan-<date>-<time>.db` and keeps the last 14 (`backup_dir`, `backup_keep` in `config.toml`). `C:\VunScan\vunscan backup` makes one now. `data_dir` and `backup_dir` may point outside `C:\VunScan`: give each a folder of its own on this server's disks (not a drive root, a network share, or a folder holding other files): the installer limits it to administrators and the service. These copies are on the same disk: also copy that folder and `config.toml` (it holds the cookie-signing key and any SMTP/Cisco secrets) off the server with your usual file backup.

To restore, as Administrator:

```powershell
Disable-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'; Disable-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Scan'
Stop-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'; Stop-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Scan'
Remove-Item C:\VunScan\data\vunscan.db-wal, C:\VunScan\data\vunscan.db-shm -ErrorAction SilentlyContinue
Copy-Item C:\VunScan\data\backups\vunscan-20261208-063012.db C:\VunScan\data\vunscan.db -Force
Enable-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'; Enable-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Scan'
Start-ScheduledTask -TaskPath \VunScan\ -TaskName 'VunScan Web'
```

Disabling the tasks first matters: the web task restarts itself every 5 minutes, and it must not open the database while you replace it.

Deleting the `-wal` and `-shm` files matters: they belong to the database being replaced, and left in place they would be applied to the restored copy.

### Upgrade and roll back

**Upgrade:** copy the new version's folder to the server and run the same installer command again (options you leave out keep their current values). It backs up the database (it prints the backup's file name: note it), stops the tasks, keeps `config.toml` and `data\`, moves the old program to `C:\VunScan\previous\`, and starts the web UI again. If pip fails, it stops before changing anything. If a later step fails, the new version does not answer, or you press Ctrl+C, it puts the previous program, its Python environment and `config.toml` back and switches the tasks on again.

**Roll back:** run the *previous* release's installer from its own folder (keep the folder you installed from), then restore the backup the upgrade made (as above), because a newer version may have changed the database. Use the file the upgrade printed, or the `vunscan-*.db` dated just *before* the upgrade: not simply the newest one, since each day's first scan adds a newer copy made by the new version.

**Uninstall:** `powershell -ExecutionPolicy Bypass -File .\scripts\uninstall-windows.ps1` (as Administrator) removes the tasks and the firewall rule, and keeps `C:\VunScan` with your data. It prints what is left to delete by hand.

### If something is wrong

| What you see | What to do |
|---|---|
| The installer says an earlier upgrade did not finish | Rare: an upgrade was cut off (a power cut, the window closed) or a file in use kept it from putting the previous version back. `C:\VunScan\UPGRADE-STOPPED.txt` lists the steps to do by hand; then run the installer again. |
| The installer stops | Its last red line says why and what to do. Most common: Python installed for one user only; the port is used by another program (`-Port 8443`); pip cannot reach the internet (set `HTTPS_PROXY`, or use `-WheelDir`). Nothing is half-installed: run it again once fixed. |
| The page doesn't load | Task Scheduler › VunScan › **VunScan Web**: is it *Running*? Read `C:\VunScan\logs\web.log`. From the server itself, try `http://localhost:8080/healthz`. Works there but not from your PC? The firewall: the rule is for the Domain profile only, and for the `-AllowFrom` addresses if given. |
| A red "The last scan failed" message | Click **See what went wrong**: the scan log names the source that could not be reached. Usually proxy or firewall; run `C:\VunScan\vunscan check`. |
| "Email is not being sent" message | Settings › **Send Test Email** shows the SMTP error. Check `smtp_host`, port, and whether the relay accepts mail from this server. |
| Findings say "version unknown" | Add the version for that asset group (Inventory, or import again). |
| Scans don't run on schedule | Task Scheduler › **VunScan Scan** › *Last Run Result*, and `C:\VunScan\logs\scan.log`. The server must be on at the scan times; missed runs start when it comes back. |
| The browser warns about the certificate | The PC doesn't trust the CA that issued it (common on a client's laptop outside your domain), or the name in the address bar isn't the one on the certificate. |
| Someone forgot their password | An admin opens **People › Reset Password** and passes on the new one. |
| Nobody can sign in (every admin locked out) | On the server, in PowerShell as Administrator: `C:\VunScan\vunscan user reset-password admin` (or any account name; `C:\VunScan\vunscan user list` shows them). It prints which database it changed, turns the account back on if it was off, and signs that account out everywhere. Add `--generate` to have it make up the password. |

## Inventory

Group identical devices into one row (same model and same firmware), with a quantity. **Import** needs only `vendor` or `model` (plus `version` and `quantity`). Product identifiers are filled in from presets, repeated rows are merged, and importing again updates groups instead of duplicating them. **Inventory → Import → Download the Excel template** gives the columns with a help sheet. [`inventory-sample.csv`](inventory-sample.csv) holds the initial device list, grouped, with the versions left blank to fill in. Details: [docs/IMPORT.md](docs/IMPORT.md).

Presets are grouped by the team's maintenance areas (the categories). Every identifier below appears in NVD's own CVE records (checked against the full NVD data in December 2026). Where NVD has no name for a product, or has stopped giving new CVEs product data, the **keywords** catch them; they are matched as exact phrases.

| Category | Preset | Identifiers (+ keywords) | Version format |
|---|---|---|---|
| Compute - Rack Servers | Cisco UCS C-Series (CIMC) | `a:cisco:integrated_management_controller` + "Cisco Integrated Management Controller" | `4.3(2.240002)` |
| | Dell PowerEdge 13G / 14G-16G / 17G | `o:dell:idrac8_firmware` / `idrac9_firmware` / `idrac10_firmware` (+ older `emc_` names) | `7.00.00.181` |
| | HPE ProLiant Gen9 / Gen10 / Gen11 | iLO 4 / iLO 5 / iLO 6 firmware, under both `hp:` and `hpe:` | `2.82`, `3.08`, `1.62` |
| Compute - Blade Servers | Cisco UCS X-Series nodes (X210c, X410c) | keywords only: NVD has no product name for them | `5.2(2.240074)` |
| Compute - Fabric Infrastructure | Cisco UCS FI 6454/6536, IOMs | `a:cisco:unified_computing_system`, `a:cisco:ucs_manager` | `4.3(4c)` |
| | Cisco UCSX-S9108 (Intersight Managed Mode) | keywords only | |
| Storage - Unified Arrays | Dell PowerStore | `o:dell:powerstoreos`, `o:dell:powerstoret_os` | `4.1.0.0` |
| | Dell Unity / Unity XT / UnityVSA | `a:dell:unity_operating_environment` (+ XT, VSA and older `emc_` names) | `5.4.0.0.5.094` |
| | Dell EMC VNX / CX4 (end of life) | VNX1 / VNX2 OE | `8.1.21.266` |
| Storage - NAS Devices | Synology | `o:synology:diskstation_manager` | `7.2.2-72806-1` |
| | QNAP QTS / QuTS hero | `o:qnap:qts`, `o:qnap:quts_hero` | `5.1.3.2578` / `h5.1.3.2578` |
| Network - SAN Switching | Cisco MDS 9100/9200/9700 | `o:cisco:nx-os` + `h:cisco:mds_9132t` etc. | `9.4(2a)` |
| | Brocade (Fabric OS) | `o:broadcom:fabric_operating_system` (+ older names) | `9.2.2d` |
| Virtualization | VMware ESXi, vSAN (as ESXi), vCenter | `o:vmware:esxi`, `a:vmware:vcenter_server` | `8.0` + update `update3e` |
| | VMware Cloud Foundation, VMware Tools | `a:vmware:cloud_foundation`, `a:vmware:tools` | `5.2.1`, `12.5.0` |
| | Windows Server 2016 / 2019 / 2022 / 2025 (hosts and VM templates) | `o:microsoft:windows_server_2016` ... `_2025` | full build `10.0.17763.6893` (`winver`) |
| VDI | Horizon Connection Server / Agent, Horizon Client | `a:vmware:horizon`, `a:vmware:horizon_client` + "Omnissa Horizon" | `2412` or `8.14.0` |
| | Unified Access Gateway, App Volumes | `a:omnissa:unified_access_gateway` (+ `vmware:`), `a:vmware:app_volumes` | `2503` |
| | Dynamic Environment Manager (DEM / UEM) | keywords only | |
| Backup - Software | Dell Avamar, Dell PPDM, Rubrik CDM | `a:dell:avamar_server` (+ older names), `a:dell:powerprotect_data_manager`, `a:rubrik:cloud_data_management` | `19.10`, `19.21`, `9.1.2` |
| Backup - Appliances | Dell PowerProtect DD / Data Domain | `o:dell:data_domain_operating_system` (+ older names) | `7.13.1.90` |
| Backup - Integrated Systems | Dell EMC IDPA (end of life) | `a:dell:emc_integrated_data_protection_appliance` | `2.7.6` |
| Disaster Recovery - Software | Zerto | keywords only (no Zerto CVE in NVD so far) | |
| File Services - Management / Filer | Nasuni Management Console, Nasuni Filer | keywords only (no Nasuni CVE in NVD so far) | |
| Monitoring - Storage Analytics | SpaceObServer | keywords only (no CVE in NVD so far) | |
| Monitoring - Infrastructure Mgmt | Cisco Intersight Virtual Appliance / Assist | `a:cisco:intersight_virtual_appliance` (+ private) | `1.0.9-589` |
| Monitoring - Support Gateways | Dell Secure Connect Gateway / ESRS | `a:dell:secure_connect_gateway` (+ ESRS names) | `5.36.00.16` |
| Monitoring - Virtualization | VMware Aria Operations (vRealize Operations) | `a:vmware:aria_operations` (+ vRealize names) | `8.18.2` |

Upgrading from an earlier version moves existing rows to these categories (Compute becomes Compute - Rack Servers, unless the row's product says otherwise) and corrects identifiers NVD never used (Unity was watched under a name with no CVEs). Old spreadsheets with the old category names still import.

**Not something a CVE scan can check.** These maintenance items have no CVE to match, so track them in your usual change process: VMware hardware version updates, zombie file and snapshot cleanup, non-VMXNET3 adapters, App Volumes / DEM / persona data cleanup, VDI template and PowerUser cleanup, backup scope and coverage reviews, and every "process and methodology review". Legacy ESXi hosts do show up: their old ESXi version collects findings, and an end-of-life date on the row marks them.

The CPE names come from NVD's dictionary. Use **Find CPE** on the asset form to search NVD live and verify or add identifiers, for example for NVIDIA products: GPU driver, vGPU, BlueField and DGX each have their own identifier.

**Keep versions current.** Every row shows when its version was last confirmed. Editing a row, importing it again, or **Still correct** under the version on its page counts as a check. Rows nobody has checked for `review_days` (default 180) get a **check version** badge, and Inventory says how many there are. A stale version is the most common source of wrong findings, in any tool.

**Accuracy tips:** add the hardware identifier wherever a preset offers one. For VMware, record the *update* (`update3e`), not just `8.0`. For Windows, record the full build including the revision number.

## Configuration

See [`config.example.toml`](config.example.toml). Main settings: SMTP (`smtp_host`, `starttls`/`ssl`, optional login), `send_when = "new" | "always"`, `min_severity`, per-severity SLA days, optional Cisco openVuln credentials (`cisco_client_id`/`cisco_client_secret`), `proxy`, `ca_bundle` (for TLS-inspecting proxies), `review_days`, `session_hours`/`idle_minutes`, and HTTPS (below). The app **refuses to start** with a setting it can't use (a misspelt `send_when`, `use_kev = "false"` in quotes, a time that isn't HH:MM, an email address without @, ...) and names each one; also with the placeholder `secret_key`, or when there is no account and no first `password` to create one from.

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
| Sign-in | Named accounts with salted scrypt password hashes (Python standard library; N=2¹⁷, r=8, p=1, about 128 MB per check, at most two at once; older hashes are upgraded at the next sign-in). Admin, operator and viewer roles, enforced on the server for every request from one permission table (`required_role` in `web.py`), not only by hiding buttons. A wrong name and a wrong password give the same answer and take the same time. 5 wrong passwords from one address lock it out for 15 minutes, and 30 from all addresses together hold back every address that has failed. The cookie is HMAC-SHA256 signed over the account, the sign-in time and the account's password hash: it expires on the server after `session_hours` (12), or `idle_minutes` (120) without a page opened, and a password change, reset or turned-off account signs that person out everywhere. HttpOnly, SameSite=Lax, `Secure` with HTTPS. Generated passwords are shown once and never put in a URL, log or email. Recovery needs administrator access to the server. |
| CSRF | Every POST/DELETE must carry an `Origin`/`Referer` from this app. Sign-out is a POST. |
| XSS / clickjacking | Jinja autoescaping, a strict Content-Security-Policy (`script-src 'self'; style-src 'self'`, no inline scripts or styles), `frame-ancestors 'none'`, `nosniff`. Links from feeds and NVD are limited to http(s). |
| SSRF | Feed URLs must be public `https://`. Every redirect hop is re-checked, and private, loopback, link-local and reserved addresses are refused. Fetches are capped at 8 MB, and errors are not echoed back. |
| XML | Feeds are parsed with `defusedxml`: a DOCTYPE or entity declaration is rejected. |
| Exports / imports | CSV cells starting with `= + - @` are prefixed with `'`, so they can't run as formulas in Excel; XLSX text cells are written as text. Imported formulas are read as their saved values, never run. |
| Host | Runs as NETWORK SERVICE with write access only to `data\` and `logs\`; the program folder is locked down before files are copied in. The firewall rule covers the Domain profile only, and only `-AllowFrom` addresses when given (kept on upgrade). |
| HTTPS | Built in (`tls_cert`), off until you add a certificate. See [HTTPS](#https). With it on: `Secure` cookies and HSTS; the `.pfx` key is unpacked encrypted, never as a plain file; `/healthz` warns 30 days before the certificate expires. Outgoing HTTPS and SMTP verify certificates against the Windows store (plus `ca_bundle`); SMTP refuses to send a password without TLS. |
| Not yet | No multi-factor sign-in and no AD/SSO. |

This product uses the NVD API but is not endorsed or certified by the NVD.

## Development

```bash
pip install --require-hashes -r requirements.txt && pip install pytest
python -m pytest -q                                    # matcher, scan, import, security, health and CSS-token tests (offline)
python scripts/demo.py --stress && python -m vunscan --config demo.toml serve   # demo UI on :8080, with extreme data
node scripts/ui-check.js --shots shots/                # contrast + layout on every page, light and dark, 5 window sizes + 200%/400% zoom (Node + Playwright)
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
