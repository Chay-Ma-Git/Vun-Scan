# VunScan

**Inventory-driven vulnerability watch for infrastructure hardware.** You record what you run (model, firmware/OS version, quantity). Twice a day VunScan checks those versions against the public vulnerability feeds and emails the team when something new turns up. Your team then triages each finding in a web dashboard: *in progress*, *risk accepted (with expiry)*, *out of warranty / EOL*, *not affected*, and so on.

It does **not** connect to your devices. No agents, no credentials and no network scanning are involved, so thousands of assets don't mean thousands of integrations.

![Overview](docs/img/overview.png)

| Finding detail & triage | Email digest |
|---|---|
| ![Finding](docs/img/finding.png) | ![Email](docs/img/email.png) |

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
5. **Enrichment.** CISA KEV marks vulnerabilities that are actually being exploited. EPSS gives the probability of exploitation in the next 30 days. Each finding also gets a **"fixed in"** hint taken from the affected range, and a **due date** from a per-severity SLA. A CISA KEV due date wins when it is sooner.
6. **Email.** After each scan, if anything is new or newly exploited, one digest goes out, grouped by CVE and sorted with exploited and critical first. **A failed scan always sends an alert.**

### Failing loudly

A scan either completes or is marked **FAILED**, for example when NVD/CISA/EPSS can't be reached, the API is rate-limited, or the inventory is empty. A failed scan opens and closes nothing, so partial data can never hide a finding. You get a failure email. The scheduled task's *Last Run Result* shows `0x1`, and the dashboard shows a red banner. The dashboard also shows a warning when no scan has succeeded for 26 hours, which catches a stopped scheduled task.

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

Asset names, hostnames, serials, IPs and locations never leave the server. The web UI uses no CDNs or external fonts.

---

## Install on Windows Server

Requirements: Windows Server 2016+ and **Python 3.11+** (from python.org, installed for all users). The server needs outbound HTTPS to the three hosts above, directly or through your proxy.

```powershell
# elevated PowerShell, in the unpacked repository folder
.\scripts\install-windows.ps1 -InstallDir C:\VunScan -Port 8080 -ScanTimes 06:30,14:30
```

The installer:

- creates a Python virtual environment in `C:\VunScan\.venv` and generates `config.toml`
- registers two **Scheduled Tasks** under `\VunScan\` that run as SYSTEM:
  - `VunScan Web`: the dashboard. It starts at boot and restarts if it stops.
  - `VunScan Scan`: `python -m vunscan scan`, run daily at each `-ScanTimes` entry. Exit code 0 = ok, 1 = scan failed, 3 = scan ok but email failed.
- adds a firewall rule for the port on the **Domain** profile only
- restricts the folder to SYSTEM and Administrators, because `config.toml` can hold the SMTP password

If the server has no internet access for pip, run `pip download -r requirements.txt -d wheels` on a connected machine, copy the `wheels` folder over, and add `-WheelDir .\wheels`.

Then:

1. Edit `C:\VunScan\config.toml`: set the SMTP relay and recipients, and add an NVD API key ([free](https://nvd.nist.gov/developers/request-an-api-key), makes scans ~10× faster) and a proxy if you need one.
2. `C:\VunScan\.venv\Scripts\python -m vunscan check` tests reachability of NVD, KEV and EPSS.
3. Load the inventory, either with **Inventory → Import CSV** in the UI or with `python -m vunscan import inventory.csv`.
4. Restart the `VunScan Web` task, open `http://<server>:8080`, enter your name, and click **Scan now**. The first scan downloads full history per product. Without an API key that takes a few minutes; later scans only fetch changes.
5. **Settings → Send test email** checks delivery.

To back up, copy `C:\VunScan\data\` (one SQLite file).

To uninstall, run `.\scripts\uninstall-windows.ps1`. It removes the tasks and the firewall rule and keeps your data.

## Inventory

Group identical devices into one row (same model and same firmware), with a quantity. **Import CSV** only needs `vendor, model, version, quantity`. The product identifiers are filled in from presets, and duplicate rows are merged. [`inventory-sample.csv`](inventory-sample.csv) holds the initial device list, grouped, with the versions left blank to fill in.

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

**Accuracy tips:** add the hardware identifier wherever a preset offers one. For VMware, record the *update* (`update3e`), not just `8.0`. For Windows, record the full build including the revision number.

## Configuration

See [`config.example.toml`](config.example.toml). Main settings: SMTP (`smtp_host`, `starttls`/`ssl`, optional login), `send_when = "new" | "always"`, `min_severity`, per-severity SLA days, `proxy`, `ca_bundle` (for TLS-inspecting proxies), and an optional shared UI `password`. Users always enter their name on sign-in, for the audit trail. For single sign-on, put IIS with Windows Authentication in front of the app.

## Development

```bash
pip install -r requirements.txt pytest
python -m pytest -q                                    # matcher + end-to-end scan tests (offline fixtures)
python scripts/demo.py && python -m vunscan --config demo.toml serve   # demo UI on :8080
```

Code layout: `vunscan/cpe.py` (applicability evaluation), `versions.py` (version comparison), `scanner.py` (scan job), `sources/feeds.py` (NVD/KEV/EPSS), `notifier.py` + `templates/email*.html` (email), `web.py` + `templates/` + `static/` (UI).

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

- Vendor advisory sources alongside NVD: Cisco PSIRT openVuln API (free, per NX-OS version), Broadcom VMSA, and Dell DSA. These would catch CVEs before NVD analyses them.
- End-of-life dates from endoflife.date
- Microsoft Teams webhook for alerts
- Per-team email routing based on asset owner
