"""Reproductions from the reliability review: each failed before its fix."""
import json
import smtplib
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vunscan import config as configmod, db as dbm, health, notifier, selfcheck
from vunscan.config import Config
from vunscan.scanner import Scanner
from test_accounts import O, sign_in, site  # noqa: F401  (pytest fixture)

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def env(tmp_path):
    cfg = Config(data_dir=tmp_path, offline_fixtures=str(FIX))
    cfg.self_monitor = False
    return cfg, dbm.Database(cfg.db_path)


def add_asset(database, name, idents, version, keywords=()):
    now = dbm.now()
    with database.connect() as c:
        return c.execute("""INSERT INTO assets (name, vendor, version, identifiers, keywords, created_at, updated_at)
                            VALUES (?,'Dell',?,?,?,?,?)""",
                         (name, version, json.dumps(idents), json.dumps(list(keywords)), now, now)).lastrowid


def open_findings(database, aid):
    with database.connect() as c:
        return {r[0] for r in c.execute("SELECT cve_id FROM findings WHERE asset_id=? AND status NOT IN "
                                        "('resolved','not_affected')", (aid,))}


# ---------- sign-in ----------
def test_sign_out_right_after_a_sign_in_ends_that_session(site, monkeypatch):
    app, _ = site
    frozen = int(time.time())
    monkeypatch.setattr(time, "time", lambda: frozen + 0.5)   # everything below happens within one second
    a = sign_in(app, "admin", "first-admin-pw")
    a.post("/logout", headers=O)
    b = sign_in(app, "admin", "first-admin-pw")                # stamped a second later than the Sign Out
    copy = TestClient(app)
    copy.cookies = b.cookies
    b.post("/logout", headers=O)
    assert copy.get("/api/whoami").status_code == 401


def test_session_ends_when_idle_and_after_a_working_day(site, monkeypatch):
    app, _ = site
    start = time.time()
    a = sign_in(app, "admin", "first-admin-pw")
    monkeypatch.setattr(time, "time", lambda: start + 100 * 60)
    assert a.get("/api/whoami").status_code == 200              # active: "last seen" moves on
    monkeypatch.setattr(time, "time", lambda: start + 200 * 60)
    assert a.get("/api/whoami").status_code == 200              # 100 min since the last page
    idle = TestClient(app)
    idle.cookies = a.cookies
    monkeypatch.setattr(time, "time", lambda: start + 330 * 60)
    assert idle.get("/api/whoami").status_code == 401           # 130 min without a page
    for h in range(4, 13, 1):                                   # busy all day...
        monkeypatch.setattr(time, "time", lambda h=h: start + h * 3600 - 60)
        a.get("/api/whoami")
    monkeypatch.setattr(time, "time", lambda: start + 12 * 3600 + 60)
    assert a.get("/api/whoami").status_code == 401              # ...still ends after session_hours


# ---------- import ----------
def test_import_preview_cannot_be_confirmed_after_it_expired(site, monkeypatch):
    from vunscan import web
    app, database = site
    ad = sign_in(app, "admin", "first-admin-pw")
    csv = b"Asset Group,Vendor,Model,Quantity,Version\nFabric A,Cisco,MDS 9132T,2,9.4(2)\n"
    r = ad.post("/assets/import", files={"file": ("inv.csv", csv, "text/csv")}, headers=O)
    token = r.text.split('name="token" value="')[1].split('"')[0]
    monkeypatch.setattr(web, "PREVIEW_SECONDS", -1)            # 30 minutes have passed
    r = ad.post("/assets/import/confirm", data={"token": token}, headers=O, follow_redirects=False)
    assert "import_expired" in r.headers["location"]
    with database.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM assets WHERE name='Fabric A'").fetchone()[0] == 0


# ---------- scanning ----------
def test_scan_keeps_its_lock_until_the_email_is_sent(env, monkeypatch):
    cfg, database = env
    add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    seen = []

    def after_scan(cfg, database, result):
        with database.connect() as c:   # what another process's scan would check before starting
            seen.append(c.execute("SELECT COUNT(*) FROM scans WHERE finished_at IS NULL").fetchone()[0])
        return True
    monkeypatch.setattr(notifier, "after_scan", after_scan)
    assert Scanner(cfg, database).run()["status"] == "ok"
    assert seen == [1]
    with database.connect() as c:
        row = c.execute("SELECT finished_at, emailed FROM scans").fetchone()
    assert row["finished_at"] and row["emailed"] == 1


def test_kev_outage_does_not_stop_the_scan(env, monkeypatch):
    cfg, database = env
    aid = add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    assert Scanner(cfg, database).run(notify=False)["status"] == "ok"
    with database.connect() as c:
        kev_before = {r[0] for r in c.execute("SELECT id FROM cves WHERE kev=1")}
        c.execute("UPDATE sync_state SET last_sync='2000-01-01T00:00:00+00:00'")
    s = Scanner(cfg, database)
    monkeypatch.setattr(s.feeds, "kev", lambda: (_ for _ in ()).throw(ConnectionError("proxy said no")))
    r = s.run(notify=False)
    assert r["status"] == "ok" and any("KEV" in w for w in r["warnings"])
    assert open_findings(database, aid)
    with database.connect() as c:
        assert {r[0] for r in c.execute("SELECT id FROM cves WHERE kev=1")} == kev_before


def test_osv_outage_does_not_stop_the_scan_or_close_vunscans_own_findings(env, monkeypatch):
    cfg, database = env
    cfg.self_monitor = True
    add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    assert Scanner(cfg, database).run(notify=False)["status"] == "ok"
    with database.connect() as c:
        me = c.execute("SELECT id FROM assets WHERE preset=?", (selfcheck.PRESET_KEY,)).fetchone()[0]
    before = open_findings(database, me)
    s = Scanner(cfg, database)
    monkeypatch.setattr(s.feeds, "osv", lambda pkgs: (_ for _ in ()).throw(ConnectionError("osv down")))
    r = s.run(notify=False)
    assert r["status"] == "ok" and any("OSV" in w for w in r["warnings"])
    assert open_findings(database, me) == before


def test_keyword_match_ends_when_the_record_no_longer_names_the_product(env):
    cfg, database = env
    aid = add_asset(database, "nas", [], "", keywords=["Nasuni"])
    with database.connect() as c:
        c.execute("""INSERT INTO cves (id, published, last_modified, vuln_status, description, severity, refs, configurations)
                     VALUES ('CVE-2099-7001','2099-01-01','2099-01-01','Received','A flaw in Nasuni Edge','HIGH','[]','[]')""")
        c.execute("INSERT INTO cve_products VALUES ('kw:nasuni', 'CVE-2099-7001')")
    s = Scanner(cfg, database)
    with database.connect() as c:
        assets = c.execute("SELECT * FROM assets").fetchall()
    s._match(assets)
    assert open_findings(database, aid) == {"CVE-2099-7001"}
    with database.connect() as c:   # NVD reworded it: the product was named by mistake
        c.execute("UPDATE cves SET description='A flaw in another vendor''s appliance' WHERE id='CVE-2099-7001'")
        assets = c.execute("SELECT * FROM assets").fetchall()
    s._match(assets)
    assert open_findings(database, aid) == set()
    with database.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM cve_products WHERE product_key='kw:nasuni'").fetchone()[0] == 0


def test_epss_is_only_asked_for_open_findings(env, monkeypatch):
    cfg, database = env
    add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    assert Scanner(cfg, database).run(notify=False)["status"] == "ok"
    with database.connect() as c:
        c.execute("UPDATE findings SET status='resolved' WHERE id = (SELECT MIN(id) FROM findings)")
        closed = c.execute("SELECT cve_id FROM findings WHERE status='resolved'").fetchone()[0]
    asked = []
    s = Scanner(cfg, database)
    monkeypatch.setattr(s.feeds, "epss", lambda ids: asked.extend(ids) or {})
    s._enrich()
    assert asked and closed not in asked


def test_feed_error_saved_without_credentials(env, monkeypatch):
    cfg, database = env
    add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    with database.connect() as c:
        c.execute("DELETE FROM feeds")
        c.execute("INSERT INTO feeds (name,url,vendor,created_at) VALUES ('V','https://example.com/f.xml','dell',?)", (dbm.now(),))
    s = Scanner(cfg, database)
    s.feeds.offline = None
    monkeypatch.setattr(s.feeds, "fetch_url", lambda url: (_ for _ in ()).throw(
        RuntimeError("redirected to https://user:hunter2@internal.example/f?token=abc")))
    with database.connect() as c:
        assets = c.execute("SELECT * FROM assets").fetchall()
    s._advisories(assets)
    with database.connect() as c:
        err = c.execute("SELECT last_error FROM feeds").fetchone()[0]
    assert err and "hunter2" not in err and "abc" not in err


# ---------- email ----------
class FakeSMTP:
    sent = []

    def __init__(self, *a, **kw):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)
        return {"gone@corp.local": (550, b"no such user")}   # what smtplib returns when some recipients fail


def test_refused_recipient_is_reported_and_the_others_are_not_emailed_again(env, monkeypatch):
    cfg, database = env
    cfg.smtp_host, cfg.mail_to = "relay", ["team@corp.local", "gone@corp.local"]
    add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    r = Scanner(cfg, database).run()
    assert r["status"] == "ok_email_failed"
    with database.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM findings WHERE notified=0").fetchone()[0] == 0
        assert "gone@corp.local" in c.execute("SELECT log FROM scans").fetchone()[0]
    assert "email_failing" in health.check(database)["problems"]


def test_digest_lists_every_new_cve(env):
    cfg, database = env
    aid = add_asset(database, "ps", ["o:dell:powerstoreos"], "3.6.0.0")
    with database.connect() as c:
        ids = []
        for i in range(60):
            cid = f"CVE-2099-{1000 + i}"
            c.execute("""INSERT INTO cves (id, published, last_modified, severity, description)
                         VALUES (?,'2099-01-01','2099-01-01','CRITICAL','x')""", (cid,))
            ids.append(c.execute("""INSERT INTO findings (asset_id, cve_id, confidence, first_seen, last_seen)
                                    VALUES (?,?,'confirmed','2099-01-01','2099-01-01')""", (aid, cid)).lastrowid)
    _, html, text = notifier.render_digest(cfg, database, ids)
    for i in range(60):
        assert f"CVE-2099-{1000 + i}" in text and f"CVE-2099-{1000 + i}" in html


# ---------- monitoring ----------
def _scans(database, warnings):
    with database.connect() as c:
        for w in warnings:
            c.execute("INSERT INTO scans (started_at, finished_at, trigger, status, warnings) VALUES (?,?,?,?,?)",
                      (dbm.now(), dbm.now(), "test", "ok", w))


def test_different_sources_failing_once_each_is_not_a_persistent_failure(env):
    _, database = env
    _scans(database, ["Cisco openVuln could not check 'MDS': timeout",
                      "EPSS scores could not be updated (timeout); the previous scores are kept.",
                      "Advisory feed 'Dell' (https://x) could not be read: timeout"])
    assert "source_failing" not in health.check(database)["problems"]


def test_one_source_failing_every_scan_is_flagged(env):
    _, database = env
    _scans(database, ["Advisory feed 'Dell' (https://x) could not be read: timeout\nEPSS scores could not be updated (x)",
                      "Advisory feed 'Dell' (https://x) could not be read: 404",
                      "Cisco openVuln could not check 'MDS': x\nAdvisory feed 'Dell' (https://x) could not be read: 500"])
    assert "source_failing" in health.check(database)["problems"]


# ---------- configuration ----------
@pytest.mark.parametrize("toml, says", [
    ('[scan]\nuse_kev = "false"\n', "use_kev must be true or false"),
    ('[email]\nsend_when = "daily"\n', "send_when"),
    ('[email]\nmin_severity = "SEVERE"\n', "min_severity"),
    ('[scan]\ntimes = ["6.30"]\n', "times"),
    ('[app]\nport = 70000\n', "port"),
    ('[app]\nreview_days = "soon"\n', "whole number"),
    ('[scan.sla_days]\nURGENT = 5\n', "unknown severity"),
    ('[email]\nsmtp_host = "relay"\n', "nobody in to"),
    ('[app]\nbase_url = "vunscan.corp.local"\n', "base_url"),
])
def test_config_mistakes_are_named_at_start(tmp_path, toml, says):
    p = tmp_path / "config.toml"
    p.write_text(toml, encoding="utf-8")
    with pytest.raises(SystemExit) as e:
        configmod.load(p)
    assert says in str(e.value)


def test_example_config_is_valid():
    root = Path(__file__).parent.parent
    configmod.load(root / "config.example.toml")
    if (root / "demo.toml").exists():   # written by scripts/demo.py; not in a fresh checkout
        configmod.load(root / "demo.toml")


# ---------- runtime ----------
@pytest.mark.parametrize("version, fixed", [((3, 51, 3), True), ((3, 53, 1), True), ((3, 50, 7), True), ((3, 44, 6), True),
                                            ((3, 51, 2), False), ((3, 50, 6), False), ((3, 49, 1), False),
                                            ((3, 45, 0), False), ((3, 44, 5), False)])
def test_sqlite_with_the_wal_reset_bug_is_named(monkeypatch, version, fixed):
    import sqlite3
    monkeypatch.setattr(sqlite3, "sqlite_version_info", version)
    assert bool(dbm.runtime()["warning"]) is not fixed


# ---------- second pass of the reliability review ----------
def known_before_kev(cfg, database, monkeypatch):
    """A scan in which the CVEs are already known but not yet on CISA's list (so the next scan's KEV flags are new)."""
    s = Scanner(cfg, database)
    monkeypatch.setattr(s.feeds, "kev", lambda: {})
    s.run(notify=False)

def test_scan_that_stops_while_emailing_is_reported_as_stuck(env):
    from datetime import datetime, timedelta
    _, database = env
    with database.connect() as c:   # status already set, no finished_at: the process died during the email
        c.execute("INSERT INTO scans (started_at, trigger, status) VALUES (?, 'scheduled', 'ok')",
                  ((datetime.now().astimezone() - timedelta(hours=8)).isoformat(),))
    assert "scan_stuck" in health.check(database)["problems"]


def test_partly_sent_email_does_not_report_newly_exploited_cves_again(env, monkeypatch):
    cfg, database = env
    cfg.smtp_host, cfg.mail_to = "relay", ["team@corp.local", "gone@corp.local"]
    add_asset(database, "esxi", ["o:vmware:esxi"], "8.0")   # CVE-2099-1301 is on the KEV list
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    known_before_kev(cfg, database, monkeypatch)
    r = Scanner(cfg, database).run()
    assert r["status"] == "ok_email_failed" and r["kev_new"]
    with database.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM kev_pending").fetchone()[0] == 0
    FakeSMTP.sent.clear()
    Scanner(cfg, database).run()
    assert FakeSMTP.sent == []   # nothing new: no second digest with the same exploited CVEs


def test_kev_still_reported_when_no_email_is_configured(env, monkeypatch):
    cfg, database = env
    add_asset(database, "esxi", ["o:vmware:esxi"], "8.0")
    known_before_kev(cfg, database, monkeypatch)
    assert Scanner(cfg, database).run()["kev_new"]
    with database.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM kev_pending").fetchone()[0] == 0


def test_digest_does_not_give_one_fix_for_assets_on_different_trains(env):
    cfg, database = env
    a = add_asset(database, "Switch A", ["o:cisco:nx-os"], "9.4(2)")
    b = add_asset(database, "Switch B", ["o:cisco:nx-os"], "10.2(3)")
    with database.connect() as c:
        c.execute("INSERT INTO cves (id, published, last_modified, severity, description) "
                  "VALUES ('CVE-2099-8001','2099-01-01','2099-01-01','HIGH','x')")
        ids = [c.execute("""INSERT INTO findings (asset_id, cve_id, confidence, fixed_in, first_seen, last_seen, due_date)
                            VALUES (?,'CVE-2099-8001','confirmed',?,'2099-01-01','2099-01-01',?)""",
                         (aid, fix, due)).lastrowid
               for aid, fix, due in ((a, "9.4(3)", "2099-03-01"), (b, "10.2(5)", "2099-02-01"))]
    _, html, text = notifier.render_digest(cfg, database, ids)
    assert "upgrade to 9.4(3)" not in text and "Fix varies by asset" in text and "Fix varies by asset" in html
    assert "Switch A (9.4(2)) -> 9.4(3)" in text and "Switch B (10.2(3)) -> 10.2(5)" in text
    assert "Due 2099-02-01" in text   # the soonest of the two


def test_digest_gives_the_common_fix_when_all_assets_share_it(env):
    cfg, database = env
    a = add_asset(database, "Switch A", ["o:cisco:nx-os"], "9.4(2)")
    b = add_asset(database, "Switch B", ["o:cisco:nx-os"], "9.4(1)")
    with database.connect() as c:
        c.execute("INSERT INTO cves (id, published, last_modified, severity, description) "
                  "VALUES ('CVE-2099-8002','2099-01-01','2099-01-01','HIGH','x')")
        ids = [c.execute("""INSERT INTO findings (asset_id, cve_id, confidence, fixed_in, first_seen, last_seen)
                            VALUES (?,'CVE-2099-8002','confirmed','9.4(3)','2099-01-01','2099-01-01')""", (aid,)).lastrowid
               for aid in (a, b)]
    _, _, text = notifier.render_digest(cfg, database, ids)
    assert "Fix: upgrade to 9.4(3) or later" in text and "->" not in text
