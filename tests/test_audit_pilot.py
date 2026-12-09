"""Reproductions from the pre-pilot review: each failed before its fix."""
import json
import sys
from pathlib import Path

import pytest

from vunscan import cpe, db as dbm
from vunscan.config import Config
from vunscan.scanner import Scanner
from vunscan.sources import advisories

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def env(tmp_path):
    cfg = Config(data_dir=tmp_path, offline_fixtures=str(FIX))
    cfg.self_monitor = False
    return cfg, dbm.Database(cfg.db_path)


def add_asset(database, name, idents, version, vendor="Dell", model=""):
    now = dbm.now()
    with database.connect() as c:
        return c.execute("""INSERT INTO assets (name, vendor, model, version, identifiers, keywords, created_at, updated_at)
                            VALUES (?,?,?,?,?,'[]',?,?)""", (name, vendor, model, version, json.dumps(idents), now, now)).lastrowid


def findings(database, aid):
    with database.connect() as c:
        return {r["cve_id"]: dict(r) for r in c.execute("SELECT * FROM findings WHERE asset_id=?", (aid,))}


def test_risk_acceptance_is_not_restored_after_a_version_change(env):
    """Accepted on one firmware, closed by an upgrade, matching again later: that is new firmware to assess."""
    cfg, database = env
    ps = add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    Scanner(cfg, database).run(notify=False)
    cid = next(iter(findings(database, ps)))
    with database.connect() as c:
        c.execute("UPDATE findings SET status='risk_accepted', accepted_until='2099-01-01', owner='storage' "
                  "WHERE asset_id=? AND cve_id=?", (ps, cid))
        c.execute("UPDATE assets SET version='99.0.0.0' WHERE id=?", (ps,))
    Scanner(cfg, database).run(notify=False)
    assert findings(database, ps)[cid]["status"] == "resolved"
    with database.connect() as c:
        c.execute("UPDATE assets SET version='3.6.0.0' WHERE id=?", (ps,))
    Scanner(cfg, database).run(notify=False)
    f = findings(database, ps)[cid]
    assert f["status"] == "new" and f["accepted_until"] is None
    assert f["owner"] == "storage"          # who looks after it stays


def test_switching_a_group_off_and_on_still_restores_the_decision(env):
    cfg, database = env
    ps = add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    Scanner(cfg, database).run(notify=False)
    cid = next(iter(findings(database, ps)))
    with database.connect() as c:
        c.execute("UPDATE findings SET status='risk_accepted', accepted_until='2099-01-01' WHERE asset_id=? AND cve_id=?", (ps, cid))
        c.execute("UPDATE assets SET active=0 WHERE id=?", (ps,))
    Scanner(cfg, database).run(notify=False)
    with database.connect() as c:
        c.execute("UPDATE assets SET active=1 WHERE id=?", (ps,))
    Scanner(cfg, database).run(notify=False)
    assert findings(database, ps)[cid]["status"] == "risk_accepted"


def test_vendor_platform_doubt_does_not_downgrade_an_nvd_confirmed_match(env):
    cfg, database = env
    ps = add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    Scanner(cfg, database).run(notify=False)
    cid, f = next((k, v) for k, v in findings(database, ps).items() if v["confidence"] == cpe.CONFIRMED)
    with database.connect() as c:
        assets = c.execute("SELECT * FROM assets WHERE id=?", (ps,)).fetchall()
    Scanner(cfg, database)._match(assets, {ps: {cid: (cpe.PLATFORM_UNVERIFIED, ["Cisco advisory x"], "")}})
    assert findings(database, ps)[cid]["confidence"] == cpe.CONFIRMED


def test_an_advisory_already_stored_is_matched_to_an_asset_added_later(env):
    _, database = env
    with database.connect() as c:
        c.execute("DELETE FROM feeds")
        fid = c.execute("INSERT INTO feeds (name,url,vendor,created_at) VALUES ('v','file:///x','',?)", (dbm.now(),)).lastrowid
    item = {"guid": "g1", "title": "Brocade Fabric OS denial of service", "link": "", "published": "", "summary": "", "cves": []}
    with database.connect() as c:
        assert advisories.store(c, fid, [item], [], "") == []
    aid = add_asset(database, "fos", ["o:broadcom:fabric_operating_system@9.2.2"], "9.2.2", vendor="Broadcom", model="G620")
    with database.connect() as c:
        c.execute("UPDATE assets SET keywords=? WHERE id=?", (json.dumps(["Brocade Fabric OS"]), aid))
        assets = c.execute("SELECT * FROM assets").fetchall()
        assert advisories.store(c, fid, [item], assets, "") == []       # not news: it is not emailed again
        row = c.execute("SELECT asset_ids, notified FROM advisories WHERE guid='g1'").fetchone()
    assert json.loads(row["asset_ids"]) == [aid] and row["notified"] == 1


def test_a_long_running_process_keeps_its_log_small(tmp_path, monkeypatch):
    from vunscan import __main__ as m
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    log = tmp_path / "web.log"
    m._log_to(str(log), keep_bytes=10_000)
    for _ in range(2000):
        print("GET /healthz 200 OK " + "x" * 40)
    sys.stdout.flush()
    assert log.stat().st_size <= 10_000 + 200
    assert (tmp_path / "web.log.1").exists()
