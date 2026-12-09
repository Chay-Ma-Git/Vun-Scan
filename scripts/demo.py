"""Seed a throw-away demo database with the sample inventory and synthetic CVE-2099-* data.

    python scripts/demo.py && python -m vunscan --config demo.toml serve
    python scripts/demo.py --stress   # also add extreme data (long, unbroken, empty, unicode, many rows) for UI testing
    python scripts/demo.py --empty    # no inventory at all: first-run / empty states
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from vunscan import db as dbm  # noqa: E402
from vunscan.config import load  # noqa: E402
from vunscan.scanner import Scanner  # noqa: E402
from vunscan import importer  # noqa: E402

import secrets  # noqa: E402


def stress(database):
    """Worst-case data for layout testing: every field long, unbroken, unicode or empty; many rows."""
    now = dbm.now()
    long_token = "PROD-DC1-ROW14-RACK22-U31-" + "X" * 60                       # no break opportunities
    words = ("Management interface exposure on isolated out-of-band network with compensating ACLs "
             "pending the quarterly change window and vendor confirmation of the fixed release ") * 6
    url = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/" + "cisco-sa-" + "a" * 220
    assets = [
        (long_token, "Compute - Rack Servers", "Hewlett Packard Enterprise Development LP (Americas)", "ProLiant DL380 Gen11 Plus " * 3,
         "4.3(2.240002a)-hotfix-build-1234567890-" + "9" * 30, "update3e-patch-" + "x" * 20, 99999),
        ("Zürich Δ 数据中心 сервер — München Ost / Rechenzentrum Süd", "Storage - Unified Arrays", "Dell Technologies", "PowerStore 9200T",
         "4.1.0.0", "", 12),
        ("Empty fields asset", "Other", "", "", "", "", 1),
        ("Nasuni edge filer with a very long descriptive name that keeps going across the whole row of the table",
         "File Services - Filer", "Nasuni", "NEA" * 30, "10.1.2-" + "1" * 40, "", 250),
    ]
    with database.connect() as c:
        ids = []
        for name, cat, vendor, model, ver, upd, qty in assets:
            cur = c.execute("""INSERT INTO assets (name, category, vendor, model, version, version_update, quantity, location,
                               owner, warranty_end, eol_date, notes, identifiers, keywords, created_at, updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            (name, cat, vendor, model, ver, upd, qty, "Building 7 / Floor 3 / Cage C / Row 14 / Rack 22 " * 2,
                             "Infrastructure Platform Engineering — Storage & Compute Operations (EMEA)", "2024-01-31", "2023-12-31",
                             words[:600], json.dumps([f"o:vendor_with_a_long_name:product_line_{i}_" + "z" * 30 for i in range(8)]),
                             json.dumps(["keyword-" + "k" * 40, "PowerStoreOS", "Zürich"]), now, now))
            ids.append(cur.lastrowid)
        cves = [("CVE-2099-1234567", 10.0, "CRITICAL", 1), ("GHSA-abcd-efgh-ijkl", 7.5, "HIGH", 0),
                ("PYSEC-2099-123456789", 5.0, "MEDIUM", 0), ("CVE-2099-0000001", None, None, 0), ("CVE-2099-7777777", 2.1, "LOW", 1)]
        for cid, score, sev, kev in cves:
            c.execute("""INSERT OR REPLACE INTO cves (id, published, last_modified, vuln_status, description, cvss_score, severity,
                         vector, cwe, refs, kev, kev_added, kev_due, kev_ransomware, kev_action, epss, epss_percentile)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (cid, "2099-01-01T00:00:00", now, "Analyzed", "[DEMO] " + words * 2, score, sev,
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H/RL:O/RC:C/CR:H/IR:H/AR:H/MAV:N/MAC:L/MPR:N/MUI:N/MS:C/MC:H/MI:H/MA:H",
                       "CWE-79, CWE-89, CWE-787, CWE-1321, CWE-400",
                       json.dumps([{"url": url, "tags": ["Vendor Advisory"]}] + [{"url": f"https://example.org/{'p' * 90}/{i}", "tags": []} for i in range(14)]),
                       kev, "2099-01-10" if kev else None, "2099-01-31" if kev else None, "Known" if kev else None,
                       ("Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable. " * 3) if kev else None,
                       0.99999 if kev else 0.0001, 0.99))
        statuses = ["new", "triage", "in_progress", "risk_accepted", "mitigated", "eol", "not_affected", "resolved"]
        n = 0
        for aid in ids:
            for cid, *_ in cves:
                st = statuses[n % len(statuses)]; n += 1
                cur = c.execute("""INSERT OR IGNORE INTO findings (asset_id, cve_id, confidence, matched, fixed_in, status, status_note,
                                   status_by, status_at, owner, ticket, accepted_until, first_seen, last_seen, due_date)
                                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                (aid, cid, ["confirmed", "platform", "version_unknown", "keyword"][n % 4],
                                 "\n".join(f"cpe:2.3:o:vendor_with_a_long_name:product_line_{i}:*:*:*:*:*:*:*:*" for i in range(6)),
                                 "4.3(5.250001)-hotfix-" + "7" * 30 if n % 2 else "", st, words[:300], "Priya Ramanathan-Lindqvist (infra)", now,
                                 "Infrastructure Platform Engineering — Storage", "CHG0012345678901234567890",
                                 "2099-12-31" if st == "risk_accepted" else None, now, now, "2020-01-01" if n % 3 == 0 else "2099-06-30"))
                if cur.lastrowid:
                    for k in range(6):
                        c.execute("INSERT INTO history (finding_id, at, actor, action, note) VALUES (?,?,?,?,?)",
                                  (cur.lastrowid, now, "Priya Ramanathan-Lindqvist (infra)", "Risk accepted", words[:240] + long_token))
        for i in range(36):
            c.execute("""INSERT INTO scans (started_at, finished_at, trigger, status, cves_fetched, new_findings, closed_findings,
                         open_findings, emailed, log) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                      (now, now, "scheduled", "failed" if i % 7 == 0 else "ok", 123456, 999, 888, 12345 if i % 5 else 0, i % 2,
                       ("ERROR " + long_token * 4 + "\n") * 3 + words))
        fid = c.execute("""INSERT INTO feeds (name, url, vendor, enabled, last_ok, last_error, created_by, created_at)
                           VALUES (?,?,?,?,?,?,?,?)""",
                        ("Vendor advisories with a very long feed name that does not fit " * 2, url, "cisco", 1, now,
                         "Feed returned HTTP 503 Service Unavailable; retried three times; " + long_token, "stress", now)).lastrowid
        for i in range(8):
            c.execute("""INSERT INTO advisories (feed_id, guid, title, link, published, summary, cves, asset_ids, first_seen)
                         VALUES (?,?,?,?,?,?,?,?,?)""",
                      (fid, f"g{i}", "[DEMO] " + words[:220] + long_token, url, now, words, " ".join(f"CVE-2099-{1000 + j}" for j in range(20)),
                       json.dumps(ids), now))
        c.execute("""INSERT INTO products (key, label, category, vendor, match, identifiers, keywords, version_hint, created_by, created_at)
                     VALUES (?,?,?,?,?,?,?,?,?,?)""",
                  ("custom-" + "y" * 40, "Custom product type with a long label " * 3, "Other", "Vendor " * 8, "",
                   json.dumps(["o:vendor:" + "p" * 80]), json.dumps(["k" * 50]), "e.g. " + "1.2.3-" * 10, "stress", now))


cfg_path = ROOT / "demo.toml"
cfg_path.write_text(f'''[app]
name = "VunScan"
data_dir = "data-demo"
secret_key = "{secrets.token_urlsafe(32)}"
host = "127.0.0.1"
open_access = true   # demo only: no password, bound to localhost
[scan]
offline_fixtures = "{(ROOT / 'tests' / 'fixtures').as_posix()}"
''', encoding="utf-8")
cfg = load(cfg_path)
if cfg.db_path.exists():
    cfg.db_path.unlink()
database = dbm.Database(cfg.db_path)
with database.connect() as c:  # offline demo: read a local sample feed instead of Cisco's live one
    c.execute("DELETE FROM feeds")
    c.execute("INSERT INTO feeds (name, url, vendor, created_by, created_at) VALUES (?,?,?,?,?)",
              ("[DEMO] Vendor advisories", (ROOT / "tests" / "fixtures" / "advisories-demo.xml").as_uri(), "cisco", "demo", dbm.now()))
if "--empty" in sys.argv:
    with database.connect() as c:
        c.execute("DELETE FROM feeds")
    print("Empty demo ready: python -m vunscan --config demo.toml serve")
    sys.exit(0)
importer.apply(database, importer.plan(database, "inventory-sample.csv", (ROOT / "inventory-sample.csv").read_bytes()))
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
from vunscan import accounts  # noqa: E402
with database.connect() as c:  # demo accounts (used when open_access is switched off), one stale inventory row
    accounts.add(c, "dana", "demo-password-1", "admin")
    accounts.add(c, "omar", "demo-password-1", "operator")
    accounts.add(c, "clientview", "demo-password-1", "viewer")
    accounts.add(c, "contractor", "demo-password-1", "viewer")
    accounts.set_active(c, "contractor", False)
    c.execute("UPDATE assets SET verified_at='2025-01-15T09:00:00+00:00' WHERE name=(SELECT MIN(name) FROM assets WHERE preset != 'vunscan-self')")
if "--stress" in sys.argv:
    stress(database)
    with database.connect() as c:
        accounts.add(c, "maximilian_von_hohenzollern_1234", "demo-password-1", "viewer")
print("Demo ready: python -m vunscan --config demo.toml serve")
