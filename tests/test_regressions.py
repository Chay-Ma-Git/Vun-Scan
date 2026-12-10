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


def _client(cfg, name="juergen"):
    c = TestClient(create_app(cfg))   # the first start creates 'admin' with cfg.password
    if name != "admin":
        from vunscan import accounts
        with dbm.Database(cfg.db_path).connect() as conn:
            if not accounts.find(conn, name):
                accounts.add(conn, name, cfg.password)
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
    assert c.post("/login", data={"name": "admin", "password": "pw"}, follow_redirects=False).status_code == 403
    r = c.post("/login", data={"name": "admin", "password": "pw"}, headers={"origin": "https://vunscan.corp.example"},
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
    assert "WARNING: No EPSS" in "\n".join(s.lines) and res["warnings"]


def test_kev_alert_survives_a_scan_that_fails_later(env, monkeypatch):
    cfg, database = env
    _add(database, "esxi", ["o:vmware:esxi"], "8.0")
    first = Scanner(cfg, database)          # the CVE is known before CISA lists it
    monkeypatch.setattr(first.feeds, "kev", lambda: {})
    assert first.run(notify=False)["status"] == "ok"
    s = Scanner(cfg, database)
    monkeypatch.setattr(s, "_advisories", lambda assets: (_ for _ in ()).throw(RuntimeError("feed down")))
    assert s.run(notify=False)["status"] == "failed"
    res = Scanner(cfg, database).run(notify=False)
    assert res["status"] == "ok" and res["kev_new"], "newly exploited CVEs must still be reported"
    # "scan --no-email" reports nothing, so the notices wait for a scan that does email
    assert Scanner(cfg, database).run(notify=False)["kev_new"] == res["kev_new"]
    assert Scanner(cfg, database).run(notify=True)["kev_new"] == res["kev_new"]
    assert Scanner(cfg, database).run(notify=True)["kev_new"] == []    # and only once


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


def test_unreadable_advisory_feed_is_a_warning_not_a_failed_scan(env):
    cfg, database = env
    _add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    with database.connect() as c:
        c.execute("INSERT INTO feeds (name, url, vendor, created_by, created_at) VALUES ('Broken', 'file:///nonexistent.xml', '', 't', ?)",
                  (dbm.now(),))
    res = Scanner(cfg, database).run(notify=False)
    assert res["status"] == "ok" and any("Broken" in w for w in res["warnings"])
    with database.connect() as c:
        assert "Broken" in c.execute("SELECT warnings FROM scans ORDER BY id DESC").fetchone()[0]
        assert c.execute("SELECT last_error FROM feeds WHERE name='Broken'").fetchone()[0]
    from vunscan.notifier import render_digest
    _, html, _ = render_digest(cfg, database, [], res)
    assert "could not be read" in html


def test_old_database_gets_new_columns(tmp_path):
    import sqlite3
    p = tmp_path / "vunscan.db"
    dbm.Database(p)
    with sqlite3.connect(p) as c:
        c.execute("ALTER TABLE scans DROP COLUMN warnings")   # as created by an older version
    dbm.Database(p)
    with sqlite3.connect(p) as c:
        assert "warnings" in {r[1] for r in c.execute("PRAGMA table_info(scans)")}


def test_backup_is_consistent_and_rotated(env, monkeypatch):
    import sqlite3
    cfg, database = env
    _add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    dest = cfg.backup_path
    assert not database.backed_up_today(dest)
    from vunscan import db as dbmod
    stamps = iter(f"2026010{i}-000000" for i in range(1, 6))

    class FakeNow:
        @staticmethod
        def now():
            class D:
                def strftime(self, fmt):
                    return next(stamps)
            return D()
    first = database.backup(dest, keep=3)
    with sqlite3.connect(first) as c:
        assert c.execute("SELECT name FROM assets").fetchone()[0] == "ps"   # a working copy
    assert database.backed_up_today(dest)
    monkeypatch.setattr(dbmod, "datetime", FakeNow)
    for _ in range(4):
        database.backup(dest, keep=3)
    assert len(list(dest.glob("vunscan-*.db"))) == 3                       # only the newest kept
    assert not list(dest.glob("*.tmp"))


def test_scan_command_writes_the_daily_backup(tmp_path):
    from vunscan.__main__ import main
    cfgfile = tmp_path / "config.toml"
    cfgfile.write_text(f'[app]\ndata_dir = "{tmp_path.as_posix()}/d"\n[scan]\noffline_fixtures = "{FIX.as_posix()}"\n')
    assert main(["--config", str(cfgfile), "scan", "--no-email"]) == 1      # empty inventory fails...
    assert list((tmp_path / "d" / "backups").glob("vunscan-*.db"))          # ...but the backup is still made
    assert main(["--config", str(cfgfile), "backup"]) == 0


def test_findings_can_be_filtered_by_how_sure_the_match_is(env):
    cfg, database = env
    _add(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    _add(database, "unknown", ["o:dell:powerstoreos"], "")
    Scanner(cfg, database).run(notify=False)
    c = _client(cfg)
    page = c.get("/findings").text
    assert "need a person to check" in page and "version unknown" in page
    only = c.get("/findings?match=version_unknown").text
    assert 'cell-title">unknown' in only and 'cell-title">ps' not in only
    assert c.get("/findings?match=check").status_code == 200


def test_upgrade_adds_new_preset_keywords_once(tmp_path):
    database = dbm.Database(tmp_path / "v.db")
    with database.connect() as c:
        c.execute("PRAGMA user_version = 0")   # a database from before the keywords existed
        c.execute("""INSERT INTO assets (name, preset, keywords, created_at, updated_at)
                     VALUES ('mds', 'cisco-mds', '["cisco nx-os", "my own"]', 'x', 'x')""")
    database = dbm.Database(tmp_path / "v.db")
    with database.connect() as c:
        kws = json.loads(c.execute("SELECT keywords FROM assets").fetchone()[0])
        assert kws == ["cisco nx-os", "my own", "Cisco MDS 9000"]       # kept, no duplicate, added
        c.execute("UPDATE assets SET keywords='[]'")                     # someone removes them on purpose
    dbm.Database(tmp_path / "v.db")
    with database.connect() as c:
        assert c.execute("SELECT keywords FROM assets").fetchone()[0] == "[]"   # stays removed


def test_inventory_review_flags_unchecked_versions(env):
    cfg, database = env
    old = _add(database, "old mds", ["o:cisco:nx-os"], "9.4(2)")
    new = _add(database, "new mds", ["o:cisco:nx-os"], "9.4(2)")
    with database.connect() as c:
        c.execute("UPDATE assets SET verified_at='2020-01-01T00:00:00+00:00' WHERE id=?", (old,))
        assert c.execute("SELECT verified_at FROM assets WHERE id=?", (new,)).fetchone()[0]   # set on insert
    c = _client(cfg)
    page = c.get("/assets").text
    assert "1 asset group has had no version check" in page and "check version" in page
    assert "new mds" not in c.get("/assets?unchecked=1").text
    r = c.post(f"/assets/{old}/checked", headers=O, follow_redirects=False)
    assert r.status_code == 303 and "no version check" not in c.get("/assets").text
    c.post(f"/assets/{new}", data={"name": "new mds", "identifiers": "o:cisco:nx-os", "version": "9.4(3)"}, headers=O)
    with database.connect() as conn:   # an edit counts as a check too (trigger)
        assert conn.execute("SELECT verified_at >= updated_at FROM assets WHERE id=?", (new,)).fetchone()[0] == 1


# ---------- found in the production-readiness review ----------
def _cve(c, cid, severity="HIGH", configs=None):
    c.execute("""INSERT OR REPLACE INTO cves (id, published, last_modified, vuln_status, description, severity, refs,
                 configurations) VALUES (?,?,?,?,?,?,?,?)""",
              (cid, "2099-01-01", "2099-01-01", "Analyzed" if configs else "Received", "A flaw in Nasuni Edge Appliance (test)", severity, "[]",
               json.dumps(configs or [])))


def _active(database):
    with database.connect() as c:
        return c.execute("SELECT * FROM assets WHERE active=1").fetchall()


def test_keyword_finding_survives_nvd_analysing_it_for_other_product_names(env):
    cfg, database = env
    aid = _add(database, "nas", [], "")
    with database.connect() as c:
        c.execute("UPDATE assets SET keywords=? WHERE id=?", (json.dumps(["Nasuni"]), aid))
        _cve(c, "CVE-2099-9001")
        c.execute("INSERT INTO cve_products VALUES ('kw:nasuni', 'CVE-2099-9001')")
    s = Scanner(cfg, database)
    s._match(_active(database))
    with database.connect() as c:   # NVD now names a product this asset group does not list
        _cve(c, "CVE-2099-9001", configs=[{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:nasuni:nasuni_filer:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.0"}]}]}])
    _, closed = s._match(_active(database))
    with database.connect() as c:
        f = c.execute("SELECT status, confidence FROM findings").fetchone()
    assert closed == 0 and (f["status"], f["confidence"]) == ("new", "keyword")


def test_cisco_outage_does_not_reopen_resolved_findings(env):
    from vunscan import scanner as sc
    cfg, database = env
    aid = _add(database, "mds", ["o:cisco:nx-os"], "9.4(2)")
    with database.connect() as c:
        _cve(c, "CVE-2099-9002")
        c.execute("""INSERT INTO findings (asset_id, cve_id, confidence, matched, fixed_in, first_seen, last_seen, status)
                     VALUES (?,?,?,?,?,?,?,'resolved')""", (aid, "CVE-2099-9002", "confirmed",
                                                         sc.CISCO_MARK + "x: affected", "", dbm.now(), dbm.now()))
    s = Scanner(cfg, database)

    class Down:
        enabled = True

        def advisories(self, *a):
            raise sc.cisco.CiscoError("HTTP 500")
    s.cisco = Down()
    extra = s._cisco(_active(database))
    assert extra and not any(extra.values())    # the resolved finding is not carried over as "still affected"
    new, _ = s._match(_active(database), extra)
    with database.connect() as c:
        assert c.execute("SELECT status FROM findings").fetchone()[0] == "resolved" and not new


def test_due_date_follows_a_later_severity_and_restarts_on_reopen(env):
    cfg, database = env
    aid = _add(database, "nas", [], "")
    with database.connect() as c:
        c.execute("UPDATE assets SET keywords=? WHERE id=?", (json.dumps(["Nasuni"]), aid))
        _cve(c, "CVE-2099-9003", severity=None)
        c.execute("INSERT INTO cve_products VALUES ('kw:nasuni', 'CVE-2099-9003')")
    s = Scanner(cfg, database)
    s._match(_active(database))
    with database.connect() as c:
        c.execute("UPDATE cves SET severity='CRITICAL' WHERE id='CVE-2099-9003'")
    s._match(_active(database))
    with database.connect() as c:
        due = c.execute("SELECT due_date FROM findings").fetchone()[0]
    assert due == (date.today() + timedelta(days=cfg.sla_days["CRITICAL"])).isoformat()


def test_fix_hint_only_from_the_release_train_the_asset_runs():
    from vunscan import cpe
    from vunscan.scanner import fixed_in
    crit = "cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*"
    cfgs = [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": crit, "versionStartIncluding": "9.3", "versionEndExcluding": "9.3(10)"},
        {"vulnerable": True, "criteria": crit, "versionStartIncluding": "10.2", "versionEndExcluding": "10.2(5)"}]}]}]
    assert fixed_in(cfgs, [crit], [cpe.Identity("o", "cisco", "nx-os", "9.3(5)")]) == "9.3(10)"


def test_esxi_ga_entry_does_not_match_a_patched_update():
    from vunscan.cpe import Identity, evaluate
    cfg = [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:vmware:esxi:8.0:-:*:*:*:*:*:*"}]}]}]
    assert not evaluate(cfg, [Identity("o", "vmware", "esxi", "8.0", "update3e")]).matched
    assert evaluate(cfg, [Identity("o", "vmware", "esxi", "8.0", "")]).matched
    cfg2 = [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:vmware:esxi:8.0:update3e:*:*:*:*:*:*"}]}]}]
    assert evaluate(cfg2, [Identity("o", "vmware", "esxi", "8.0", "U3e")]).matched   # how people write it


def test_switched_off_asset_group_stops_counting(env):
    cfg, database = env
    aid = _add(database, "nas", [], "")
    with database.connect() as c:
        c.execute("UPDATE assets SET keywords=? WHERE id=?", (json.dumps(["Nasuni"]), aid))
        _cve(c, "CVE-2099-9004")
        c.execute("INSERT INTO cve_products VALUES ('kw:nasuni', 'CVE-2099-9004')")
    s = Scanner(cfg, database)
    s._match(_active(database))
    with database.connect() as c:
        c.execute("UPDATE assets SET active=0 WHERE id=?", (aid,))
    s._match(_active(database))
    with database.connect() as c:
        assert c.execute("SELECT status FROM findings").fetchone()[0] == "resolved"
        c.execute("UPDATE assets SET active=1 WHERE id=?", (aid,))
    new, _ = s._match(_active(database))
    with database.connect() as c:                      # back on: open again, with the status it had
        assert c.execute("SELECT status FROM findings").fetchone()[0] == "new"
    assert not new                                     # ...and not emailed a second time


def test_switching_a_group_back_on_keeps_triage_decisions(env):
    cfg, database = env
    aid = _add(database, "nas", [], "")
    with database.connect() as c:
        c.execute("UPDATE assets SET keywords=? WHERE id=?", (json.dumps(["Nasuni"]), aid))
        _cve(c, "CVE-2099-9005")
        c.execute("INSERT INTO cve_products VALUES ('kw:nasuni', 'CVE-2099-9005')")
    s = Scanner(cfg, database)
    s._match(_active(database))
    with database.connect() as c:
        c.execute("UPDATE findings SET status='risk_accepted', accepted_until='2099-01-01', status_by='dana'")
        c.execute("UPDATE assets SET active=0 WHERE id=?", (aid,))
    s._match(_active(database))
    with database.connect() as c:
        c.execute("UPDATE assets SET active=1 WHERE id=?", (aid,))
    s._match(_active(database))
    with database.connect() as c:
        assert tuple(c.execute("SELECT status, accepted_until FROM findings").fetchone()) == ("risk_accepted", "2099-01-01")


def test_deleted_default_feed_stays_deleted(env):
    cfg, database = env
    with database.connect() as c:
        c.execute("DELETE FROM feeds")
    dbm.Database(cfg.db_path)                          # every start / scan opens the database again
    with database.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM feeds").fetchone()[0] == 0


def test_config_mistakes_get_a_plain_message(tmp_path):
    from vunscan.config import load
    cases = {
        '[app]\nport = 80 80\n': "line 2",
        '[app]\ntls_cert = "C:\\VunScan\\x.pfx"\n': "single quotes",
    }
    for text, expected in cases.items():
        f = tmp_path / "c.toml"
        f.write_text(text, encoding="utf-8")
        with pytest.raises(SystemExit, match=expected):
            load(f)
    f.write_bytes('[app]\nname = "Zürich"\n'.encode("cp1252"))   # Notepad "ANSI"
    with pytest.raises(SystemExit, match="UTF-8"):
        load(f)
    f.write_text("[app]\ntls_cert = 'C:\\VunScan\\x.pfx'\n", encoding="utf-8-sig")   # BOM + single quotes: fine
    assert load(f).tls_cert == "C:\\VunScan\\x.pfx"


def test_every_python_file_compiles_without_warnings():
    # "\V" in "C:\VunScan" inside a normal string is an invalid escape: a warning today, an error in later Pythons.
    import pathlib
    import warnings
    root = pathlib.Path(__file__).resolve().parents[1]
    for d in ("vunscan", "scripts", "tests"):
        for p in (root / d).rglob("*.py"):
            with warnings.catch_warnings():
                warnings.simplefilter("error")
                compile(p.read_text(encoding="utf-8"), str(p), "exec")
