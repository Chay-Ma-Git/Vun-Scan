"""Reproductions from the independent scanner/database review: each failed before its fix."""
import json
from pathlib import Path
import pytest
from vunscan import db as dbm
from vunscan.config import Config
FIX = Path(__file__).parent / "fixtures"

@pytest.fixture
def aenv(tmp_path):
    cfg = Config(data_dir=tmp_path, offline_fixtures=str(FIX))
    return cfg, dbm.Database(cfg.db_path)

def add_asset(database, name, idents=(), version="", keywords=()):
    now = dbm.now()
    with database.connect() as c:
        c.execute("""INSERT INTO assets (name, version, identifiers, keywords, created_at, updated_at)
                     VALUES (?,?,?,?,?,?)""", (name, version, json.dumps(list(idents)), json.dumps(list(keywords)), now, now))
        return c.execute("SELECT last_insert_rowid()").fetchone()[0]

def add_finding(database, asset_id, cid, sev, status="new", **kw):
    now = dbm.now()
    with database.connect() as c:
        c.execute("INSERT OR IGNORE INTO cves (id, severity, vuln_status) VALUES (?,?,?)", (cid, sev, "Analyzed"))
        cols = dict(asset_id=asset_id, cve_id=cid, confidence="confirmed", status=status, first_seen=now, last_seen=now, **kw)
        c.execute(f"INSERT INTO findings ({','.join(cols)}) VALUES ({','.join('?'*len(cols))})", list(cols.values()))
        return c.execute("SELECT last_insert_rowid()").fetchone()[0]


from vunscan import db as dbm, health
from vunscan.scanner import Scanner

def test_health_flags_a_source_failing_every_scan(aenv):
    cfg, database = aenv
    add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    with database.connect() as c:
        c.execute("DELETE FROM feeds")
        c.execute("INSERT INTO feeds (name,url,vendor,created_at) VALUES ('Vendor','file:///nonexistent/feed.xml','dell',?)", (dbm.now(),))
    for _ in range(3):
        r = Scanner(cfg, database).run(notify=False)
    print("\nscan status:", r["status"], "| warnings:", r["warnings"])
    h = health.check(database)
    print("health:", h["ok"], h["problems"])
    assert not h["ok"], "monitor sees OK although a configured source has failed on every scan"


from vunscan.scanner import Scanner

def st(database, aid):
    with database.connect() as c:
        return {r["cve_id"]: r["status"] for r in c.execute("SELECT * FROM findings WHERE asset_id=?", (aid,))}

def test_clearing_all_identifiers_closes_findings(aenv):
    cfg, database = aenv
    cfg.self_monitor = False
    ps = add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    add_asset(database, "esxi", ["o:vmware:esxi"], "8.0")
    Scanner(cfg, database).run(notify=False)
    print("\nwith identifier:", st(database, ps))
    with database.connect() as c:   # wrong identifier was set; the user clears it
        c.execute("UPDATE assets SET identifiers='[]' WHERE id=?", (ps,))
    r = Scanner(cfg, database).run(notify=False)
    print("identifiers cleared:", st(database, ps), "closed:", r["closed"])
    assert all(s == "resolved" for s in st(database, ps).values())


from vunscan import notifier

def test_unscored_finding_is_emailed_once_scored(aenv, monkeypatch):
    cfg, database = aenv
    cfg.smtp_host, cfg.mail_to = "relay.local", ["sec@example.org"]      # defaults: min_severity=LOW, send_when=new
    sent = []
    monkeypatch.setattr(notifier, "send", lambda cfg, subj, html, text, to=None: sent.append((subj, text)))
    a = add_asset(database, "esx")
    add_finding(database, a, "CVE-2099-0001", "HIGH")
    unscored = add_finding(database, a, "CVE-2099-0002", "NONE")   # NVD "Awaiting Analysis": no score yet
    notifier.after_scan(cfg, database, {"status": "ok", "scan_id": 1})
    print("email 1:", sent[-1][0], "| contains 0002:", "CVE-2099-0002" in sent[-1][1])
    with database.connect() as c:
        print("notified flag of unscored finding after email 1:", c.execute("SELECT notified FROM findings WHERE id=?", (unscored,)).fetchone()[0])
        c.execute("UPDATE cves SET severity='CRITICAL', cvss_score=9.8 WHERE id='CVE-2099-0002'")  # NVD scores it later
    n = len(sent)
    r = notifier.after_scan(cfg, database, {"status": "ok", "scan_id": 2})
    print("email 2 sent:", r, "| emails total:", len(sent))
    assert len(sent) > n, "CRITICAL finding was never emailed"


from vunscan.scanner import Scanner

def status(database):
    with database.connect() as c:
        return {r["cve_id"]: (r["status"], r["accepted_until"]) for r in c.execute("SELECT * FROM findings WHERE asset_id=1")}

def test_switch_group_off_and_on_keeps_triage(aenv):
    cfg, database = aenv
    ps = add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    add_asset(database, "esxi", ["o:vmware:esxi"], "8.0")
    assert Scanner(cfg, database).run(notify=False)["status"] == "ok"
    with database.connect() as c:
        c.execute("UPDATE findings SET status='risk_accepted', accepted_until='2027-06-30' WHERE asset_id=? AND cve_id='CVE-2099-1201'", (ps,))
        c.execute("UPDATE findings SET status='mitigated' WHERE asset_id=? AND cve_id='CVE-2099-1202'", (ps,))
    print("\nbefore:", status(database))
    with database.connect() as c: c.execute("UPDATE assets SET active=0 WHERE id=?", (ps,))
    Scanner(cfg, database).run(notify=False)
    print("group off:", status(database))
    with database.connect() as c: c.execute("UPDATE assets SET active=1 WHERE id=?", (ps,))
    Scanner(cfg, database).run(notify=False)
    after = status(database)
    print("group on:", after)
    assert after["CVE-2099-1201"][0] == "risk_accepted" and after["CVE-2099-1202"][0] == "mitigated"


from vunscan.scanner import Scanner
from vunscan import selfcheck

def counts(database):
    with database.connect() as c:
        return c.execute("""SELECT a.preset='vunscan-self' AS self, f.status, COUNT(*) FROM findings f JOIN assets a ON a.id=f.asset_id
                            GROUP BY 1,2""").fetchall()

def test_self_monitor_off_closes_its_findings(aenv):
    cfg, database = aenv
    add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    assert cfg.self_monitor
    r = Scanner(cfg, database).run(notify=False); assert r["status"] == "ok", r
    print("\nself_monitor=on :", [tuple(x) for x in counts(database)])
    cfg.self_monitor = False
    r = Scanner(cfg, database).run(notify=False); assert r["status"] == "ok", r
    print("self_monitor=off:", [tuple(x) for x in counts(database)])
    with database.connect() as c:
        print("scan open_findings:", c.execute("SELECT open_findings FROM scans ORDER BY id DESC").fetchone()[0])
        n = c.execute("SELECT COUNT(*) FROM findings f JOIN assets a ON a.id=f.asset_id WHERE a.preset=? AND f.status='new'", (selfcheck.PRESET_KEY,)).fetchone()[0]
    assert n == 0, f"{n} self-monitor findings still open after self_monitor was turned off"


def test_end_stopped_scans_unblocks_scan_now(tmp_path):
    """Repro: the installer stops the tasks mid-scan; the unfinished row blocked Scan Now for hours."""
    from vunscan import db as dbm
    d = dbm.Database(tmp_path / "v.db")
    with d.connect() as c:
        c.execute("INSERT INTO scans (started_at, trigger) VALUES (?, 'manual')", (dbm.now(),))
        c.execute("INSERT INTO scans (started_at, finished_at, trigger, status) VALUES (?, ?, 'scheduled', 'ok')",
                  (dbm.now(), dbm.now()))
    assert d.end_stopped_scans() == 1
    with d.connect() as c:
        rows = c.execute("SELECT status, finished_at IS NOT NULL, log FROM scans ORDER BY id").fetchall()
    assert rows[0][0] == "failed" and rows[0][1] and "Stopped before it finished" in rows[0][2]
    assert rows[1][0] == "ok"
    assert d.end_stopped_scans() == 0
