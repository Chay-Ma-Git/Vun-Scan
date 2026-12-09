"""VunScan watches itself.

The app is software running on a server in the client's network, so it belongs in its own risk
register. Every scan keeps one managed inventory row up to date ("VunScan server"):

* Python itself and the Windows Server build it runs on -> matched through NVD like any asset
* every installed Python package (FastAPI, Starlette, Jinja2, httpx, ...) -> checked against
  OSV.dev, the open-source vulnerability database used by pip-audit and GitHub

Findings land on that row and are triaged like any other.
"""
from __future__ import annotations

import json
import platform
import sys
from importlib import metadata

from . import __version__, db as dbm

PRESET_KEY = "vunscan-self"
NAME = "VunScan server (this app)"
WINDOWS_SERVER = {"14393": "windows_server_2016", "17763": "windows_server_2019",
                  "20348": "windows_server_2022", "26100": "windows_server_2025"}
SEV_MAP = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}


def python_version() -> str:
    return ".".join(str(p) for p in sys.version_info[:3])


def windows_build() -> tuple[str, str] | None:
    """(product, full build like 10.0.17763.6893) on Windows Server, else None."""
    if sys.platform != "win32":
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            build = str(winreg.QueryValueEx(k, "CurrentBuildNumber")[0])
            ubr = winreg.QueryValueEx(k, "UBR")[0]
    except OSError:
        return None
    product = WINDOWS_SERVER.get(build)
    return (product, f"10.0.{build}.{ubr}") if product else None


def packages() -> list[tuple[str, str]]:
    """Every installed distribution in this environment (direct and transitive dependencies)."""
    seen = {}
    for d in metadata.distributions():
        name = (d.metadata["Name"] or "").strip()
        if name and name.lower() not in ("pip", "setuptools", "wheel"):
            seen[name.lower()] = (name, d.version)
    return sorted(seen.values(), key=lambda p: p[0].lower())


def identifiers() -> list[str]:
    ids = [f"a:python:python@{python_version()}"]
    win = windows_build()
    if win:
        ids.append(f"o:microsoft:{win[0]}@{win[1]}")
    return ids


def describe_host() -> str:
    win = windows_build()
    os_part = f"Windows Server {win[0][-4:]} ({win[1]})" if win else f"{platform.system()} {platform.release()}"
    return f"Python {python_version()} on {os_part}"


def ensure_asset(conn) -> int:
    """Create or refresh the managed row. Respects 'Include in scans' if someone switched it off."""
    pkgs = packages()
    notes = ("Managed automatically by VunScan; refreshed on every scan. Python packages: "
             + ", ".join(f"{n} {v}" for n, v in pkgs))
    now = dbm.now()
    row = conn.execute("SELECT id FROM assets WHERE preset=?", (PRESET_KEY,)).fetchone()
    vals = (NAME, "Software", "VunScan", describe_host(), __version__, json.dumps(identifiers()), notes[:4000], now)
    if row:
        conn.execute("""UPDATE assets SET name=?, category=?, vendor=?, model=?, version=?, identifiers=?, notes=?,
                        keywords='[]', quantity=1, updated_at=? WHERE id=?""", (*vals, row["id"]))
        return row["id"]
    return conn.execute("""INSERT INTO assets (name, category, vendor, model, version, identifiers, notes, updated_at,
                           keywords, quantity, preset, location, created_at)
                           VALUES (?,?,?,?,?,?,?,?,'[]',1,?,'this server',?)""", (*vals, PRESET_KEY, now)).lastrowid


# ---- OSV -------------------------------------------------------------------
def finding_id(vuln: dict) -> str:
    """Prefer the CVE alias so the same issue lines up with NVD, KEV and EPSS."""
    cves = sorted(a for a in vuln.get("aliases", []) if a.startswith("CVE-"))
    return cves[0] if cves else vuln["id"]


def severity(vuln: dict) -> str:
    s = (vuln.get("database_specific") or {}).get("severity", "")
    return SEV_MAP.get(str(s).upper(), "NONE")


def fixed_versions(vuln: dict, package: str) -> str:
    out = []
    for aff in vuln.get("affected", []):
        if (aff.get("package") or {}).get("name", "").lower() != package.lower():
            continue
        for rng in aff.get("ranges", []):
            out += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return ", ".join(dict.fromkeys(out))


def store_vuln(conn, vuln: dict, package: str, version: str) -> tuple[str, tuple[str, list[str], str]]:
    cid = finding_id(vuln)
    refs = [{"url": r.get("url", ""), "tags": ["Vendor Advisory"] if r.get("type") == "ADVISORY" else []}
            for r in vuln.get("references", [])][:40]
    desc = (vuln.get("summary") or vuln.get("details") or "").strip()[:2000]
    # NVD's record wins when it exists (richer CVSS); OSV fills the gap for GHSA-only advisories.
    conn.execute("""INSERT INTO cves (id, published, last_modified, vuln_status, description, severity, refs, configurations)
                    VALUES (?,?,?,?,?,?,?, '[]')
                    ON CONFLICT(id) DO UPDATE SET description=excluded.description, severity=excluded.severity,
                      refs=excluded.refs, last_modified=excluded.last_modified
                    WHERE cves.vuln_status='OSV'""",
                 (cid, vuln.get("published"), vuln.get("modified"), "OSV", desc, severity(vuln), json.dumps(refs)))
    crit = [f"pypi:{package}@{version}  (OSV {vuln['id']})"]
    return cid, ("confirmed", crit, fixed_versions(vuln, package))
