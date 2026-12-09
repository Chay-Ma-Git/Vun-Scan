"""Regression tests for defects found in the line-by-line review (one test per defect)."""
import json
import warnings
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vunscan import db as dbm, importer
from vunscan.config import Config, load
from vunscan.scanner import Scanner
from vunscan.security import safe_next
from vunscan.web import create_app

warnings.filterwarnings("ignore", category=DeprecationWarning)
FIX = Path(__file__).parent / "fixtures"
SECRET = "x" * 40
O = {"origin": "http://testserver"}


def _add(database, name, idents, version):
    now = dbm.now()
    with database.connect() as c:
        return c.execute("""INSERT INTO assets (name, version, identifiers, keywords, created_at, updated_at)
                            VALUES (?,?,?,'[]',?,?)""", (name, version, json.dumps(idents), now, now)).lastrowid


@pytest.fixture
def env(tmp_path):
    cfg = Config(data_dir=tmp_path, offline_fixtures=str(FIX), secret_key=SECRET, password="Grüße-2026")
    return cfg, dbm.Database(cfg.db_path)


def _client(cfg, name="Jürgen"):
    c = TestClient(create_app(cfg))
    r = c.post("/login", data={"name": name, "password": cfg.password}, headers=O, follow_redirects=False)
    assert r.status_code == 303 and "error" not in r.headers["location"]
    return c


# ---------- install / config ----------
def test_config_with_bom_loads(tmp_path):
    """Windows PowerShell 5.1 writes config.toml with a byte-order mark."""
    p = tmp_path / "config.toml"
    p.write_bytes("﻿[app]\nsecret_key = \"abc\"\n[email]\nto = \"ops@example.com\"\n".encode())
    cfg = load(p)
    assert cfg.secret_key == "abc"
    assert cfg.mail_to == ["ops@example.com"]          # a single address written as a string


# ---------- auth / CSRF / redirects ----------
def test_non_ascii_name_and_password(env):
    c = _client(env[0])
    assert c.get("/").status_code == 200
    r = c.post("/login", data={"name": "Bo", "password": "pä"}, headers=O, follow_redirects=False)
    assert r.status_code == 303 and "error" in r.headers["location"]


@pytest.mark.parametrize("bad", ["/\t/evil.example", "/\\evil.example", "/a\\b", "/\n/x", "//evil", "https://evil"])
def test_safe_next_rejects_tricks(bad):
    assert safe_next(bad) == "/"


def test_bare_host_in_trusted_origins_does_not_trust_empty_origin(tmp_path):
    cfg = Config(data_dir=tmp_path, secret_key=SECRET, password="pw", trusted_origins=["vunscan.corp.example"])
    c = TestClient(create_app(cfg))
    assert c.post("/login", data={"name": "a", "password": "pw"}, follow_redirects=False).status_code == 403
    r = c.post("/login", data={"name": "a", "password": "pw"}, headers={"origin": "https://vunscan.corp.example"},
               follow_redirects=False)
    assert r.status_code == 303


# ---------- finding status ----------
def test_expired_acceptance_does_not_block_other_changes(env):
    cfg, database = env
    _add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    assert Scanner(cfg, database).run(notify=False)["status"] == "ok"
    with database.connect() as c:
        fid = c.execute("SELECT id FROM findings LIMIT 1").fetchone()[0]
        c.execute("UPDATE findings SET status='risk_accepted', accepted_until=? WHERE id=?",
                  ((date.today() - timedelta(days=1)).isoformat(), fid))
    Scanner(cfg, database).run(notify=False)
    with database.connect() as c:
        row = c.execute("SELECT status, accepted_until FROM findings WHERE id=?", (fid,)).fetchone()
    assert row["status"] == "triage" and row["accepted_until"] is None
    c = _client(cfg)
    stale = (date.today() - timedelta(days=1)).isoformat()   # what an older page would still post
    r = c.post("/api/findings/status", json={"ids": [fid], "status": "in_progress", "accepted_until": stale}, headers=O)
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("body", [{"ids": ["x"], "status": "triage"}, {"ids": "1", "status": "triage"}, [1, 2], "null"])
def test_bad_status_input_is_400(env, body):
    c = _client(env[0])
    r = c.post("/api/findings/status", content=json.dumps(body), headers={**O, "content-type": "application/json"})
    assert r.status_code == 400


def test_status_skips_deleted_findings_and_keeps_owner(env):
    cfg, database = env
    _add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    Scanner(cfg, database).run(notify=False)
    with database.connect() as c:
        fid = c.execute("SELECT id FROM findings LIMIT 1").fetchone()[0]
        c.execute("UPDATE findings SET owner='Storage team' WHERE id=?", (fid,))
    c = _client(cfg)
    r = c.post("/api/findings/status", json={"ids": [fid, 999999], "status": "in_progress"}, headers=O).json()
    assert r["updated"] == 1
    with database.connect() as conn:
        assert conn.execute("SELECT owner FROM findings WHERE id=?", (fid,)).fetchone()[0] == "Storage team"


def test_bad_api_values_are_400(env):
    c = _client(env[0])
    assert c.post("/api/assets/quick", json={"product": "dell-powerstore", "quantity": [1]}, headers=O).status_code == 400
    assert c.post("/api/products", json={"label": "x", "identifiers": [1, None]}, headers=O).status_code == 400
    assert c.post("/api/products", json="not an object", headers=O).status_code == 400


def test_asset_group_links_resolve(env):
    cfg, database = env
    aid = _add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    Scanner(cfg, database).run(notify=False)
    with database.connect() as conn:
        fid = conn.execute("SELECT id FROM findings WHERE asset_id=?", (aid,)).fetchone()[0]
    c = _client(cfg)
    assert f'href="/assets/{aid}/edit"' in c.get(f"/findings/{fid}").text
    assert c.get(f"/assets/{aid}/edit").status_code == 200


def test_csv_exports_have_bom(env):
    c = _client(env[0])
    for url in ("/assets.csv", "/findings.csv"):
        assert c.get(url).content.startswith(b"\xef\xbb\xbf")


# ---------- scanner ----------
def test_epss_failure_after_matching_is_a_warning(env, monkeypatch):
    cfg, database = env
    _add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    s = Scanner(cfg, database)
    calls = {"n": 0}
    real = s.feeds.epss

    def flaky(ids):
        calls["n"] += 1
        if calls["n"] > 1:   # the first call (enrich) works, the one for brand-new CVEs fails
            raise ConnectionError("EPSS 503")
        return real(ids)
    monkeypatch.setattr(s.feeds, "epss", flaky)
    res = s.run(notify=False)
    assert res["status"] == "ok" and res["new"]
    assert "Warning: no EPSS" in "\n".join(s.lines)


def test_kev_alert_survives_a_scan_that_fails_later(env, monkeypatch):
    cfg, database = env
    _add(database, "esxi", ["o:vmware:esxi"], "8.0")
    s = Scanner(cfg, database)
    monkeypatch.setattr(s, "_advisories", lambda assets: (_ for _ in ()).throw(RuntimeError("feed down")))
    assert s.run(notify=False)["status"] == "failed"
    res = Scanner(cfg, database).run(notify=False)
    assert res["status"] == "ok" and res["kev_new"], "newly exploited CVEs must still be reported"
    assert Scanner(cfg, database).run(notify=False)["kev_new"] == []   # and only once


def test_second_process_cannot_start_a_scan(env):
    cfg, database = env
    _add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    with database.connect() as c:   # another process's scan, started a minute ago
        c.execute("INSERT INTO scans (started_at, trigger) VALUES (?, 'schedule')", (dbm.now(),))
    from vunscan.scanner import ScanError
    with pytest.raises(ScanError, match="already running"):
        Scanner(cfg, database).run(notify=False)
    with database.connect() as c:   # a crashed scan from yesterday does not block forever
        c.execute("UPDATE scans SET started_at='2000-01-01T00:00:00+00:00'")
    assert Scanner(cfg, database).run(notify=False)["status"] == "ok"


# ---------- import ----------
@pytest.mark.parametrize("cell", ["13/14/2024", "0/5/2024", "5/0/2024", "31/02/2024"])
def test_impossible_dates_are_row_errors(cell):
    assert importer._date(cell)[0] is None and "not a real date" in importer._date(cell)[1]


def test_huge_id_is_a_row_error(env):
    cfg, database = env
    data = "Asset Group,Vendor,Model,Quantity,Version,id\nA,Dell,PowerStore 500T,1,3.6,1e400\n".encode()
    plan = importer.plan(database, "x.csv", data)
    assert plan.rows[0].action == "error"


def test_findings_page_says_when_it_is_capped_and_csv_is_not(env):
    cfg, database = env
    aid = _add(database, "big", ["o:dell:powerstoreos"], "3.6")
    now = dbm.now()
    with database.connect() as c:
        c.executemany("INSERT INTO cves (id, published, last_modified, vuln_status, description, refs) VALUES (?,?,?,'Analyzed','x','[]')",
                      [(f"CVE-2099-{k:05d}", now, now) for k in range(1005)])
        c.executemany("INSERT INTO findings (asset_id, cve_id, confidence, matched, fixed_in, first_seen, last_seen) VALUES (?,?,'confirmed','','',?,?)",
                      [(aid, f"CVE-2099-{k:05d}", now, now) for k in range(1005)])
    c = _client(cfg)
    assert "Showing the first 1,000 of 1,005" in c.get("/findings").text
    assert c.get("/findings.csv").text.count("CVE-2099-") == 1005
