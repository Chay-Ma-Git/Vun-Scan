"""Seed a throw-away demo database with the sample inventory and synthetic CVE-2099-* data.

    python scripts/demo.py && python -m vunscan --config demo.toml serve
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from vunscan import db as dbm  # noqa: E402
from vunscan.config import load  # noqa: E402
from vunscan.scanner import Scanner  # noqa: E402
from vunscan.web import import_csv  # noqa: E402

import secrets  # noqa: E402

cfg_path = ROOT / "demo.toml"
cfg_path.write_text(f'''[app]
name = "VunScan"
data_dir = "data-demo"
secret_key = "{secrets.token_urlsafe(32)}"
host = "127.0.0.1"
open_access = true   # demo only: no password, bound to localhost
[scan]
offline_fixtures = "{(ROOT / 'tests' / 'fixtures').as_posix()}"
''')
cfg = load(cfg_path)
if cfg.db_path.exists():
    cfg.db_path.unlink()
database = dbm.Database(cfg.db_path)
with database.connect() as c:  # offline demo: read a local sample feed instead of Cisco's live one
    c.execute("DELETE FROM feeds")
    c.execute("INSERT INTO feeds (name, url, vendor, created_by, created_at) VALUES (?,?,?,?,?)",
              ("[DEMO] Vendor advisories", (ROOT / "tests" / "fixtures" / "advisories-demo.xml").as_uri(), "cisco", "demo", dbm.now()))
import_csv(database, (ROOT / "inventory-sample.csv").read_text())
demo_versions = {  # example versions so the demo shows matches
    "MDS 9132T": ("9.4(2)", ""), "UCS C240 M6SX": ("4.3(2.240002)", ""), "UCS C220 M7S": ("4.3(4.242038)", ""),
    "PowerStore 500T": ("3.6.0.0", ""), "PowerStore 1200T": ("4.1.0.0", ""), "ESXi 8.0 U3 hosts": ("8.0", "update3e"),
    "vCenter Server": ("8.0", "update3d"), "VMware Cloud Foundation": ("5.2.1", ""),
    "Hyper-V Server 2019 host": ("10.0.17763.6893", ""), "ProLiant DL360 Gen9": ("2.82", ""),
    "UCS Fabric Interconnect 6454": ("4.3(2b)", ""),
}
with database.connect() as c:
    for name, (v, u) in demo_versions.items():
        c.execute("UPDATE assets SET version=?, version_update=? WHERE name=?", (v, u, name))
    c.execute("UPDATE assets SET warranty_end='2025-06-30', eol_date='2020-12-31' WHERE name IN ('VNX5300','CLARiiON CX4-480')")
    c.execute("UPDATE assets SET warranty_end='2026-03-31' WHERE name='ProLiant DL360 Gen9'")
    c.execute("UPDATE assets SET warranty_end='2028-09-30' WHERE name LIKE 'UCS C2%' OR name LIKE 'PowerStore%'")
Scanner(cfg, database).run(trigger="demo", notify=False)
with database.connect() as c:  # pretend the advisories arrived after the baseline so they show as new
    c.execute("UPDATE advisories SET notified=0")
with database.connect() as c:
    def setst(cve, asset, status, note, by="Priya (infra)", until=None, owner=""):
        fid = c.execute("SELECT f.id FROM findings f JOIN assets a ON a.id=f.asset_id WHERE cve_id=? AND a.name=?", (cve, asset)).fetchone()
        if fid:
            c.execute("UPDATE findings SET status=?, status_note=?, status_by=?, status_at=?, accepted_until=?, owner=? WHERE id=?",
                      (status, note, by, dbm.now(), until, owner, fid[0]))
            c.execute("INSERT INTO history (finding_id, at, actor, action, note) VALUES (?,?,?,?,?)",
                      (fid[0], dbm.now(), by, status.replace('_', ' ').capitalize(), note))
    setst("CVE-2099-1202", "PowerStore 500T", "risk_accepted", "Mgmt port on isolated OOB VLAN; upgrade in Q1 change window", until="2027-01-05")
    setst("CVE-2099-1101", "UCS C240 M6SX", "in_progress", "CIMC upgrade scheduled", owner="Compute team")
    setst("CVE-2099-1601", "ProLiant DL360 Gen9", "eol", "Gen9 past HPE support; replacement in FY27 budget")
print("Demo ready: python -m vunscan --config demo.toml serve")
