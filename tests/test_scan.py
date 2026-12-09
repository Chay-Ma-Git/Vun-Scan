import json
from pathlib import Path

import pytest

from vunscan import db as dbm
from vunscan.config import Config
from vunscan.notifier import render_digest, render_failure
from vunscan.scanner import Scanner
from vunscan.web import import_csv

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def env(tmp_path):
    cfg = Config(data_dir=tmp_path, offline_fixtures=str(FIX))
    database = dbm.Database(cfg.db_path)
    return cfg, database


def add(database, name, idents, version="", update="", keywords=()):
    now = dbm.now()
    with database.connect() as c:
        c.execute("""INSERT INTO assets (name, version, version_update, identifiers, keywords, created_at, updated_at)
                     VALUES (?,?,?,?,?,?,?)""", (name, version, update, json.dumps(idents), json.dumps(list(keywords)), now, now))
        return c.execute("SELECT last_insert_rowid()").fetchone()[0]


def findings(database):
    with database.connect() as c:
        return {(r["name"], r["cve_id"]): dict(r) for r in c.execute(
            "SELECT a.name, f.* FROM findings f JOIN assets a ON a.id=f.asset_id")}


def test_end_to_end(env):
    cfg, database = env
    mds = add(database, "mds", ["o:cisco:nx-os", "h:cisco:mds_9132t"], "9.4(2)")
    add(database, "esxi", ["o:vmware:esxi"], "8.0", "update3e")
    add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    add(database, "nasuni", [], keywords=["Nasuni"])
    res = Scanner(cfg, database).run(notify=False)
    assert res["status"] == "ok", res
    f = findings(database)
    assert ("mds", "CVE-2099-1001") in f          # in range, platform listed
    assert ("mds", "CVE-2099-1002") not in f      # Nexus-only
    assert ("mds", "CVE-2099-1003") not in f      # fixed before 9.4(2)
    assert ("esxi", "CVE-2099-1301") in f and ("esxi", "CVE-2099-1302") not in f
    assert ("ps", "CVE-2099-1201") in f and ("ps", "CVE-2099-1202") in f
    assert f[("ps", "CVE-2099-1201")]["fixed_in"] == "4.1.0.0"
    assert f[("nasuni", "CVE-2099-1701")]["confidence"] == "keyword"
    assert f[("mds", "CVE-2099-1001")]["due_date"] is not None
    with database.connect() as c:
        assert c.execute("SELECT kev FROM cves WHERE id='CVE-2099-1001'").fetchone()[0] == 1

    # triage decisions survive re-scans; upgrades auto-resolve
    with database.connect() as c:
        c.execute("UPDATE findings SET status='not_affected' WHERE cve_id='CVE-2099-1202'")
        c.execute("UPDATE assets SET version='9.4(3)' WHERE id=?", (mds,))
    res = Scanner(cfg, database).run(notify=False)
    f = findings(database)
    assert f[("ps", "CVE-2099-1202")]["status"] == "not_affected"
    assert f[("mds", "CVE-2099-1001")]["status"] == "resolved"
    assert res["closed"] == 1

    subject, html, text = render_digest(cfg, database, [r["id"] for r in f.values()])
    assert "new vulnerabilit" in subject and "CVE-2099-1301" in html and "EXPLOITED" in html


def test_failure_changes_nothing(env, monkeypatch):
    cfg, database = env
    add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    assert Scanner(cfg, database).run(notify=False)["status"] == "ok"
    with database.connect() as c:
        c.execute("UPDATE assets SET version='9.9'")   # would close everything...
    s = Scanner(cfg, database)
    monkeypatch.setattr(s.feeds, "kev", lambda: (_ for _ in ()).throw(ConnectionError("proxy said no")))
    res = s.run(notify=False)
    assert res["status"] == "failed" and "KEV" in res["error"]
    assert all(r["status"] == "new" for r in findings(database).values())   # ...but nothing was closed
    with database.connect() as c:
        assert c.execute("SELECT status FROM scans ORDER BY id DESC").fetchone()[0] == "failed"
    assert "FAILED" in render_failure(cfg, res, "log")[0].upper()


def test_empty_inventory_fails(env):
    cfg, database = env
    assert Scanner(cfg, database).run(notify=False)["status"] == "failed"


def test_csv_import_uses_presets(env):
    cfg, database = env
    text = (Path(__file__).parent.parent / "inventory-sample.csv").read_text()
    added, skipped, errors = import_csv(database, text)
    assert added >= 20 and not errors
    with database.connect() as c:
        mds = c.execute("SELECT * FROM assets WHERE model='DS-C9132T-K9'").fetchone()
        assert set(json.loads(mds["identifiers"])) == {"o:cisco:nx-os", "h:cisco:mds_9132t"}
        assert mds["quantity"] == 8


def test_vunscan_monitors_itself(env):
    from vunscan import selfcheck
    cfg, database = env
    add(database, "mds", ["o:cisco:nx-os"], "9.4(2)")
    assert Scanner(cfg, database).run(notify=False)["status"] == "ok"
    with database.connect() as c:
        me = c.execute("SELECT * FROM assets WHERE preset=?", (selfcheck.PRESET_KEY,)).fetchone()
    assert me is not None and me["category"] == "Software"
    assert any(i.startswith("a:python:python@") for i in json.loads(me["identifiers"]))
    f = findings(database)
    mine = f[(selfcheck.NAME, "CVE-2099-0901")]                  # OSV record, keyed by its CVE alias
    assert mine["confidence"] == "confirmed" and mine["fixed_in"] == "99.0"
    assert not any(k[1].startswith("GHSA-demo-0000-0002") for k in f)   # fixed range: not affected
    # a second scan keeps one managed row, and an empty inventory (only the self row) still fails loudly
    Scanner(cfg, database).run(notify=False)
    with database.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM assets WHERE preset=?", (selfcheck.PRESET_KEY,)).fetchone()[0] == 1
        c.execute("DELETE FROM assets WHERE preset != ?", (selfcheck.PRESET_KEY,))
    assert Scanner(cfg, database).run(notify=False)["status"] == "failed"


def test_finding_opens_as_a_page(env):
    """Findings open on their own page (no side panel); the Back link only ever points inside the app."""
    from dataclasses import replace
    from fastapi.testclient import TestClient
    from vunscan.web import create_app
    cfg, database = env
    add(database, "mds", ["o:cisco:nx-os"], "9.4(2)")
    Scanner(cfg, database).run(notify=False)
    fid = next(iter(findings(database).values()))["id"]
    c = TestClient(create_app(replace(cfg, secret_key="s" * 40, password="pw")))
    c.post("/login", data={"name": "Ana", "password": "pw"}, headers={"origin": "http://testserver"})
    page = c.get(f"/findings/{fid}?back=/findings%3Fstatus%3Dall").text
    assert '<a href="/findings?status=all" class="back">← Findings</a>' in page and 'id="status-form"' in page
    assert 'href="/" class="back"' in c.get(f"/findings/{fid}?back=//evil.example").text
    assert f'href="/findings/{fid}?back=' in c.get("/findings").text
