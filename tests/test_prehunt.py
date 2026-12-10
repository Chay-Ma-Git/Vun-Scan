"""Reproductions from the independent pre-install review: each one failed on the code before its fix."""
import io
import json
import re
import smtplib
import sqlite3
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient

from vunscan import accounts, catalog, cpe, db as dbm, health, importer, notifier, selfcheck
from vunscan.config import Config
from vunscan.scanner import Scanner
from vunscan.web import create_app

O = {"origin": "http://testserver"}
SECRET = "x" * 40


# ---------- a small NVD of our own ----------
def cve(cid, configs, desc="desc", sev="HIGH", lm="2099-02-01T10:00:00.000", score=8.0):
    metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": sev,
                                                                  "vectorString": "x"}}]} if score else {}
    return {"id": cid, "published": "2099-01-01T00:00:00.000", "lastModified": lm, "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": desc}], "metrics": metrics, "configurations": configs,
            "references": []}


def node(*matches, op="OR"):
    return {"operator": op, "cpeMatch": list(matches)}


def m(criteria, vulnerable=True, **rng):
    return {"vulnerable": vulnerable, "criteria": criteria, **rng}


def one(criteria, **rng):
    return [{"nodes": [node(m(criteria, **rng))]}]


class Env:
    def __init__(self, tmp: Path, self_monitor=False):
        self.fix = tmp / "fix"
        (self.fix / "nvd").mkdir(parents=True)
        self.cfg = Config(data_dir=tmp / "data", offline_fixtures=str(self.fix))
        self.cfg.self_monitor = self_monitor
        self.db = dbm.Database(self.cfg.db_path)
        self.x("DELETE FROM feeds")
        self.set_cves([])

    def set_cves(self, cves):
        (self.fix / "nvd" / "x.json").write_text(json.dumps({"vulnerabilities": [{"cve": c} for c in cves]}))

    def set_kev(self, ids, added="2022-03-03"):
        (self.fix / "kev.json").write_text(json.dumps({"vulnerabilities": [
            {"cveID": i, "dateAdded": added, "dueDate": "2099-03-24"} for i in ids]}))

    def set_osv(self, data):
        (self.fix / "osv.json").write_text(json.dumps(data))

    def add(self, name, idents, version="", keywords=(), update=""):
        now = dbm.now()
        with self.db.connect() as c:
            return c.execute("""INSERT INTO assets (name, vendor, version, version_update, identifiers, keywords,
                                created_at, updated_at) VALUES (?,'X',?,?,?,?,?,?)""",
                             (name, version, update, json.dumps(idents), json.dumps(list(keywords)), now, now)).lastrowid

    def scan(self, **kw):
        return Scanner(self.cfg, self.db).run(notify=False, **kw)

    def q(self, sql, *a):
        with self.db.connect() as c:
            return [dict(r) for r in c.execute(sql, a)]

    def x(self, sql, *a):
        with self.db.connect() as c:
            c.execute(sql, a)

    def open(self):
        return {r["cve_id"] for r in self.q("SELECT cve_id FROM findings WHERE status NOT IN ('resolved','not_affected')")}


@pytest.fixture
def e(tmp_path):
    return Env(tmp_path)


# ---------- scan ----------
def test_corrected_nvd_record_closes_its_finding(e):
    e.add("mds", ["o:cisco:nx-os"], "9.4(2)")
    e.set_cves([cve("CVE-2099-0001", one("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)"))])
    e.scan()
    assert e.open() == {"CVE-2099-0001"}
    # NVD takes NX-OS out of the record: a product search never returns it again
    e.set_cves([cve("CVE-2099-0001", one("cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", versionEndExcluding="17.9"),
                    lm="2099-03-01T00:00:00.000")])
    week_ago = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    e.x("UPDATE cves SET fetched_at=?", week_ago)
    e.scan()
    assert e.open() == set()


def test_removed_identifier_keeps_the_teams_decision_for_when_it_comes_back(e):
    aid = e.add("srv", ["o:dell:idrac9_firmware", "o:dell:emc_idrac9_firmware"], "6.10")
    e.set_cves([cve("CVE-2099-0002", one("cpe:2.3:o:dell:idrac9_firmware:*:*:*:*:*:*:*:*", versionEndExcluding="7.0"))])
    e.scan()
    e.x("UPDATE findings SET status='risk_accepted', status_by='alice', accepted_until='2099-01-01'")
    e.x("UPDATE assets SET identifiers=? WHERE id=?", json.dumps(["o:dell:emc_idrac9_firmware"]), aid)
    e.scan()
    e.x("UPDATE assets SET identifiers=? WHERE id=?",
        json.dumps(["o:dell:idrac9_firmware", "o:dell:emc_idrac9_firmware"]), aid)
    e.scan()
    assert [(r["status"], r["accepted_until"]) for r in e.q("SELECT * FROM findings")] == [("risk_accepted", "2099-01-01")]


def test_osv_advisory_that_gains_a_cve_id_keeps_its_triage(tmp_path):
    e = Env(tmp_path, self_monitor=True)
    e.add("ps", ["o:dell:powerstoreos"], "3.6.0.0")   # a scan needs some inventory
    vuln = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": [], "summary": "anyio flaw", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"name": "anyio"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "99"}]}]}]}
    e.set_osv({"anyio": [vuln]})
    e.scan()
    e.x("UPDATE findings SET status='mitigated', status_by='alice' WHERE cve_id LIKE 'GHSA%'")
    vuln["aliases"] = ["CVE-2099-4444"]
    e.set_osv({"anyio": [vuln]})
    e.scan()
    rows = e.q("SELECT cve_id, status FROM findings")
    assert rows == [{"cve_id": "CVE-2099-4444", "status": "mitigated"}]


def test_series_name_in_the_platform_list_does_not_exclude_a_model(e):
    e.add("mds", ["o:cisco:nx-os", "h:cisco:mds_9132t"], "9.4(2)")
    os_ = lambda: node(m("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)"))  # noqa: E731
    a = cve("CVE-2099-000A", [{"operator": "AND", "nodes": [os_(), node(m("cpe:2.3:h:cisco:mds_9132t:-:*:*:*:*:*:*:*", False))]}])
    b = cve("CVE-2099-000B", [{"operator": "AND", "nodes": [os_(), node(m("cpe:2.3:h:cisco:mds_9000:-:*:*:*:*:*:*:*", False),
                                                                        m("cpe:2.3:h:cisco:nexus_9000:-:*:*:*:*:*:*:*", False))]}])
    e.set_cves([a, b])
    e.scan()
    assert e.open() == {"CVE-2099-000A", "CVE-2099-000B"}


def test_a_different_series_still_excludes_the_model():
    idents = [cpe.Identity("o", "cisco", "nx-os", "9.4(2)"), cpe.Identity("h", "cisco", "mds_9132t", "")]
    cfg = [{"operator": "AND", "nodes": [node(m("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)")),
                                         node(m("cpe:2.3:h:cisco:nexus_9000:-:*:*:*:*:*:*:*", False))]}]
    assert not cpe.evaluate(cfg, idents, {"h:cisco:mds_9132t"}).matched


@pytest.mark.parametrize("update,matched", [("U1", True), ("U3c", True), ("U3d", False), ("U3e", False)])
def test_ranges_with_update_levels_compare_the_update(update, matched):
    cfg = one("cpe:2.3:o:vmware:esxi:*:*:*:*:*:*:*:*", versionStartIncluding="8.0", versionEndExcluding="8.0_u3d")
    assert cpe.evaluate(cfg, [cpe.Identity("o", "vmware", "esxi", "8.0", update)]).matched is matched


def test_asset_deleted_during_a_scan_does_not_fail_the_scan(e, monkeypatch):
    e.add("keep", ["o:dell:powerstoreos"], "3.6.0.0")
    gone = e.add("to-delete", ["o:cisco:nx-os"], "9.4(2)")
    e.set_cves([cve("CVE-2099-0005", one("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.0")),
                cve("CVE-2099-0006", one("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)"))])
    orig = Scanner._enrich

    def enrich(self, *a, **k):
        e.x("DELETE FROM assets WHERE id=?", gone)   # the web UI, meanwhile
        return orig(self, *a, **k)
    monkeypatch.setattr(Scanner, "_enrich", enrich)
    assert e.scan()["status"] == "ok"
    assert e.open() == {"CVE-2099-0005"}


def test_reopened_finding_gets_a_new_due_date_that_lasts(e):
    aid = e.add("ps", ["o:dell:powerstoreos"], "3.6.0.0")
    e.set_cves([cve("CVE-2099-0007", one("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.0"))])
    e.scan()
    e.x("UPDATE findings SET first_seen='2025-01-01T00:00:00+00:00', due_date='2025-01-31'")
    e.x("UPDATE assets SET version='4.0' WHERE id=?", aid)
    e.scan()
    e.x("UPDATE assets SET version='3.6.0.0' WHERE id=?", aid)
    e.scan()
    e.scan()
    due = e.q("SELECT due_date FROM findings")[0]["due_date"]
    assert due > datetime.now().date().isoformat()


def test_scan_killed_by_the_time_limit_is_marked_failed(e):
    old = (datetime.now(timezone.utc) - timedelta(hours=6)).replace(microsecond=0).isoformat()
    e.x("INSERT INTO scans (started_at, trigger) VALUES (?, 'scheduled')", old)
    e.scan()
    assert e.q("SELECT status, finished_at IS NOT NULL AS done FROM scans ORDER BY id LIMIT 1")[0] == {"status": "failed", "done": 1}


def test_years_old_kev_entries_are_not_reported_as_newly_exploited(e):
    e.add("ps", ["o:dell:powerstoreos"], "3.6.0.0")
    e.set_cves([cve("CVE-2099-0011", one("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)"))])
    e.set_kev(["CVE-2099-0011"])
    e.scan()
    e.add("mds", ["o:cisco:nx-os"], "9.4(2)")   # its product's CVEs have been on CISA's list for years
    assert e.scan()["kev_new"] == []


def test_v5_upgrade_does_not_pin_the_current_version(e):
    aid = e.add("r740s", ["o:dell:idrac9_firmware"], "6.10")
    e.x("UPDATE assets SET preset='dell-idrac9' WHERE id=?", aid)
    e.x("PRAGMA user_version = 4")
    dbm.Database(e.cfg.db_path)
    idents = json.loads(e.q("SELECT identifiers FROM assets")[0]["identifiers"])
    assert not [i for i in idents if "@" in i], idents


def test_v6_upgrade_unpins_identifiers_pinned_by_the_v5_upgrade(e):
    aid = e.add("r740s", ["o:dell:idrac9_firmware", "o:dell:emc_idrac9_firmware@6.10"], "6.10")
    e.x("UPDATE assets SET preset='dell-idrac9' WHERE id=?", aid)
    e.x("PRAGMA user_version = 5")
    dbm.Database(e.cfg.db_path)
    assert json.loads(e.q("SELECT identifiers FROM assets")[0]["identifiers"]) == \
        ["o:dell:idrac9_firmware", "o:dell:emc_idrac9_firmware"]


def test_many_findings_do_not_hit_the_sql_variable_limit(e, monkeypatch):
    e.add("win", ["o:microsoft:windows_server_2019"], "10.0.17763.6893")
    e.set_cves([cve(f"CVE-2099-{10000 + i}", one("cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*",
                                                 versionEndExcluding=f"10.0.17763.{7000 + i}")) for i in range(1200)])
    real_connect = sqlite3.connect

    def small_limit(*a, **k):   # SQLite builds before 3.32 allow only 999 variables in one statement
        c = real_connect(*a, **k)
        c.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 999)
        return c
    monkeypatch.setattr(dbm.sqlite3, "connect", small_limit)
    r = e.scan()
    assert r["status"] == "ok", r.get("error")
    assert len(e.open()) == 1200


def test_scan_leaves_gaps_for_web_saves(e, monkeypatch):
    for i in range(6):
        e.add(f"a{i}", ["o:dell:powerstoreos"], "3.6.0.0")
    slept = []
    import vunscan.scanner as S
    real_eval, real_sleep = cpe.evaluate, time.sleep

    def slow_eval(*a, **k):
        real_sleep(0.3)   # a large inventory: each asset's transaction takes a while
        return real_eval(*a, **k)
    e.set_cves([cve("CVE-2099-0005", one("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.0"))])
    monkeypatch.setattr(S.cpe, "evaluate", slow_eval)
    monkeypatch.setattr(S.time, "sleep", lambda s: (slept.append(s), real_sleep(s)))
    e.scan()
    assert len([s for s in slept if s >= 0.1]) >= 5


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
        return {}


def body(msg, kind="plain"):
    return next(p.get_content() for p in msg.walk() if p.get_content_type() == f"text/{kind}")


@pytest.fixture
def mail(tmp_path, monkeypatch):
    cfg = Config(data_dir=tmp_path, offline_fixtures=str(Path(__file__).parent / "fixtures"))
    cfg.self_monitor = False
    cfg.smtp_host, cfg.mail_to = "relay", ["team@corp.local"]
    FakeSMTP.sent = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    database = dbm.Database(cfg.db_path)
    now = dbm.now()
    with database.connect() as c:
        aid = c.execute("""INSERT INTO assets (name, vendor, version, identifiers, keywords, created_at, updated_at)
                           VALUES ('PowerStore A','Dell','1.0','[]','["x"]',?,?)""", (now, now)).lastrowid
    return cfg, database, aid


def test_every_vendor_advisory_is_in_the_email(mail):
    cfg, database, aid = mail
    with database.connect() as c:
        fid = c.execute("INSERT INTO feeds (name,url,created_at) VALUES ('Dell','https://x/rss',?)", (dbm.now(),)).lastrowid
        for i in range(15):
            c.execute("INSERT INTO advisories (feed_id,guid,title,link,asset_ids,first_seen) VALUES (?,?,?,?,?,?)",
                      (fid, f"g{i}", f"ADVISORY-{i:02d}", f"https://x/{i}", json.dumps([aid]), dbm.now()))
        c.execute("UPDATE advisories SET dismissed=1 WHERE guid='g14'")
    notifier.after_scan(cfg, database, {"status": "ok", "scan_id": 1, "kev_new": [], "warnings": []})
    txt, html = body(FakeSMTP.sent[-1]), body(FakeSMTP.sent[-1], "html")
    assert all(f"ADVISORY-{i:02d}" in txt and f"ADVISORY-{i:02d}" in html for i in range(14))
    assert "ADVISORY-14" not in txt   # dismissed in the web UI


def test_unscored_finding_is_emailed_and_again_once_scored(mail):
    cfg, database, aid = mail
    with database.connect() as c:
        c.execute("INSERT INTO cves (id, vuln_status, description, severity) VALUES ('CVE-2026-9999','Awaiting Analysis','RCE','NONE')")
        c.execute("INSERT INTO findings (asset_id, cve_id, confidence, first_seen, last_seen) VALUES (?,'CVE-2026-9999','keyword',?,?)",
                  (aid, dbm.now(), dbm.now()))
    notifier.after_scan(cfg, database, {"status": "ok", "scan_id": 1, "kev_new": [], "warnings": []})
    assert len(FakeSMTP.sent) == 1 and "CVE-2026-9999" in body(FakeSMTP.sent[0])
    notifier.after_scan(cfg, database, {"status": "ok", "scan_id": 2, "kev_new": [], "warnings": []})
    assert len(FakeSMTP.sent) == 1   # not again while still unscored
    with database.connect() as c:
        c.execute("UPDATE cves SET severity='CRITICAL', cvss_score=9.8 WHERE id='CVE-2026-9999'")
    notifier.after_scan(cfg, database, {"status": "ok", "scan_id": 3, "kev_new": [], "warnings": []})
    assert len(FakeSMTP.sent) == 2 and "CVE-2026-9999" in body(FakeSMTP.sent[1])


def test_email_has_date_and_message_id(mail):
    cfg, _, _ = mail
    notifier.send(cfg, "s", "<p>h</p>", "t")
    msg = FakeSMTP.sent[-1]
    assert msg["Date"] and re.match(r"<.+@.+>", msg["Message-ID"])


def test_backup_check_allows_for_a_slow_first_scan(mail):
    import os
    cfg, database, _ = mail
    tz = datetime.now().astimezone().tzinfo
    day1, now = datetime(2026, 12, 9, 6, 35, tzinfo=tz), datetime(2026, 12, 10, 8, 40, tzinfo=tz)
    bd = cfg.backup_path
    bd.mkdir(parents=True)
    f = bd / "vunscan-20261209-063500.db"
    f.write_bytes(b"x")
    os.utime(f, (day1.timestamp(), day1.timestamp()))
    with database.connect() as c:
        c.execute("INSERT INTO scans (started_at, finished_at, trigger, status) VALUES (?,?,'scheduled','ok')",
                  (datetime(2026, 12, 9, 14, 30, tzinfo=tz).isoformat(), datetime(2026, 12, 9, 14, 40, tzinfo=tz).isoformat()))
        c.execute("INSERT INTO scans (started_at, trigger) VALUES (?, 'scheduled')", (datetime(2026, 12, 10, 6, 30, tzinfo=tz).isoformat(),))
    assert health.check(database, now=now, backup_dir=bd)["problems"] == []


# ---------- web ----------
@pytest.fixture
def site(tmp_path):
    cfg = Config(data_dir=tmp_path, secret_key=SECRET, password="first-admin-pw")
    app = create_app(cfg)
    database = dbm.Database(cfg.db_path)
    with database.connect() as c:
        accounts.add(c, "zoe", "viewer-password", "viewer")
        accounts.add(c, "otto", "operator-password", "operator")
    return app, database


def sign_in(app, name, pw):
    c = TestClient(app)
    r = c.post("/login", data={"name": name, "password": pw}, headers=O, follow_redirects=False)
    assert r.status_code == 303 and "error" not in r.headers["location"], r.headers["location"]
    return c


def test_signing_in_to_another_account_does_not_reset_the_throttle(site):
    app, _ = site
    c = TestClient(app)
    blocked = 0
    for rnd in range(5):
        for i in range(4):
            r = c.post("/login", data={"name": "admin", "password": f"guess-{rnd}-{i}"}, headers=O, follow_redirects=False)
            blocked += "error=wait" in r.headers["location"]
        c.post("/login", data={"name": "zoe", "password": "viewer-password"}, headers=O, follow_redirects=False)
    assert blocked > 0


def test_re_enabling_an_account_does_not_revive_old_sessions(site):
    app, database = site
    adm = sign_in(app, "admin", "first-admin-pw")
    old = sign_in(app, "otto", "operator-password")
    with database.connect() as c:
        uid = c.execute("SELECT id FROM users WHERE name='otto'").fetchone()[0]
    adm.post(f"/people/{uid}", data={"action": "disable"}, headers=O)
    adm.post(f"/people/{uid}", data={"action": "enable"}, headers=O)
    assert old.get("/api/whoami").status_code == 401
    sign_in(app, "otto", "operator-password")   # a fresh sign-in works


def test_password_change_right_after_signing_in_again_keeps_you_signed_in(site):
    app, _ = site
    for _ in range(3):
        c = sign_in(app, "zoe", "viewer-password")
        c.post("/logout", headers=O, follow_redirects=False)
    c = sign_in(app, "zoe", "viewer-password")
    c.post("/account/password", data={"current": "viewer-password", "new": "new-password-123", "confirm": "new-password-123"},
           headers=O, follow_redirects=False)
    assert c.get("/api/whoami").status_code == 200


def test_a_request_running_during_a_password_change_does_not_undo_it(site, monkeypatch):
    app, database = site
    cl = sign_in(app, "otto", "operator-password")
    import vunscan.web as W
    started, release = threading.Event(), threading.Event()
    real = importer.plan

    def slow_plan(*a, **k):
        started.set()
        release.wait(10)
        return real(*a, **k)
    monkeypatch.setattr(W.importer, "plan", slow_plan)
    # "seen" well in the past, so the slow request would refresh the cookie
    with database.connect() as c:
        u = c.execute("SELECT id, pw_hash FROM users WHERE name='otto'").fetchone()
    now = int(time.time())
    import hashlib
    import hmac
    key = hashlib.sha256(f"{SECRET}\0{u['pw_hash']}".encode()).digest()
    sig = hmac.new(key, f"{u['id']}|{now - 600}|{now - 300}".encode(), hashlib.sha256).hexdigest()
    slow = TestClient(app)
    slow.cookies.set("vunscan_user", f"{u['id']}|{now - 600}|{now - 300}|{sig}")
    res = {}
    t = threading.Thread(target=lambda: res.update(r=slow.post(
        "/assets/import", files={"file": ("inv.csv", b"vendor,model\r\nCisco,X\r\n", "text/csv")}, headers=O)))
    t.start()
    assert started.wait(10)
    cl.post("/account/password", data={"current": "operator-password", "new": "brand-new-pass-1", "confirm": "brand-new-pass-1"},
            headers=O, follow_redirects=False)
    release.set()
    t.join()
    assert "vunscan_user" not in res["r"].headers.get("set-cookie", "")   # no cookie signed with the old password


def test_a_waiting_database_write_does_not_stall_other_requests(site):
    """Needs a real server: TestClient gives each request its own event loop."""
    import socket

    import httpx
    import uvicorn
    app, database = site
    with database.connect() as c:
        aid = c.execute("INSERT INTO assets (name, created_at, updated_at) VALUES ('a','x','x')").lastrowid
        c.execute("INSERT INTO cves (id) VALUES ('CVE-1')")
        fid = c.execute("""INSERT INTO findings (asset_id, cve_id, confidence, first_seen, last_seen)
                           VALUES (?,'CVE-1','confirmed','x','x')""", (aid,)).lastrowid
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    cl = httpx.Client(base_url=base, headers={"origin": base})
    cl.post("/login", data={"name": "admin", "password": "first-admin-pw"})
    lock = sqlite3.connect(database.path)
    lock.execute("BEGIN IMMEDIATE")   # the scan process holds the write lock
    t = threading.Thread(target=lambda: cl.post("/api/findings/status", json={"ids": [fid], "status": "triage"}, timeout=60))
    try:
        t.start()
        time.sleep(0.5)
        t0 = time.time()
        assert httpx.get(base + "/healthz", timeout=30).status_code in (200, 503)
        assert time.time() - t0 < 2
    finally:
        lock.rollback()
        lock.close()
        t.join()
        server.should_exit = True
        th.join(10)


# ---------- import / export ----------
def test_control_character_does_not_break_the_excel_export(site):
    app, _ = site
    op = sign_in(app, "otto", "operator-password")
    op.post("/assets", data={"name": "Core switch\x0b A", "vendor": "Cisco", "model": "N9K", "keywords": "nexus",
                             "category": "Network", "quantity": "1"}, headers=O, follow_redirects=False)
    r = op.get("/assets.xlsx")
    assert r.status_code == 200
    ws = openpyxl.load_workbook(io.BytesIO(r.content)).active
    assert "Core switch A" in [c.value for c in ws["B"]]


def test_long_match_text_cannot_break_imports(site):
    app, database = site
    op = sign_in(app, "otto", "operator-password")
    r = op.post("/api/products", json={"label": "My box", "identifiers": [], "keywords": ["mybox"],
                                       "match": "a" * 299 + ".x"}, headers=O)
    assert r.status_code == 200
    with database.connect() as c:
        re.compile(c.execute("SELECT match FROM products").fetchone()[0])
    r = op.post("/assets/import", files={"file": ("inv.csv", b"vendor,model\r\nCisco,N9K\r\n", "text/csv")}, headers=O)
    assert r.status_code == 200


def test_a_bad_stored_pattern_is_skipped():
    assert catalog.guess(None, "Cisco", "N9K", [{"match": "a\\", "builtin": 0}, {"match": "n9k", "builtin": 1, "key": "k"}])["key"] == "k"


def _imp(client, data):
    r = client.post("/assets/import", files={"file": ("inv.csv", data, "text/csv")}, headers=O)
    tok = re.search(r'name="token" value="([^"]+)"', r.text).group(1)
    return client.post("/assets/import/confirm", data={"token": tok}, headers=O, follow_redirects=False)


def _assets(database):
    with database.connect() as c:
        return [dict(a) for a in c.execute("SELECT * FROM assets WHERE preset != ? ORDER BY id", (selfcheck.PRESET_KEY,))]


def test_merged_quantity_is_saved_when_the_first_row_has_none(site):
    app, database = site
    op = sign_in(app, "otto", "operator-password")
    _imp(op, b"name,vendor,model,version,quantity,keywords\r\nesx,VMware,ESXi,8.0,,esxi\r\nesx,VMware,ESXi,8.0,5,esxi\r\n")
    _imp(op, b"name,vendor,model,version,quantity,keywords\r\nesx,VMware,ESXi,8.0,,esxi\r\nesx,VMware,ESXi,8.0,2,esxi\r\n")
    assert [a["quantity"] for a in _assets(database)] == [3]


def test_unknown_category_on_update_keeps_the_current_one(site):
    app, database = site
    op = sign_in(app, "otto", "operator-password")
    _imp(op, b"name,vendor,model,version,keywords\r\nesx,VMware,ESXi,8.0,esxi\r\n")
    with database.connect() as c:
        c.execute("UPDATE assets SET category='VDI'")
    _imp(op, b"name,vendor,model,version,category,keywords\r\nesx,VMware,ESXi,8.0,V D I,esxi\r\n")
    assert [a["category"] for a in _assets(database)] == ["VDI"]


def test_reimporting_the_export_keeps_products_and_vunscans_own_row(site):
    app, database = site
    with database.connect() as c:
        selfcheck.ensure_asset(c)
    adm = sign_in(app, "admin", "first-admin-pw")
    adm.post("/api/assets/quick", json={"product": "cisco-mds", "name": "Fabric A", "model": "MDS fabric switch",
                                        "version": "9.4(2)"}, headers=O)

    def presets():
        with database.connect() as c:
            return [(a["name"], a["preset"]) for a in c.execute("SELECT * FROM assets ORDER BY id")]
    before = presets()
    x = adm.get("/assets.xlsx").content
    r = adm.post("/assets/import", files={"file": ("vunscan-inventory.xlsx", x)}, headers=O)
    tok = re.search(r'name="token" value="([^"]+)"', r.text).group(1)
    adm.post("/assets/import/confirm", data={"token": tok}, headers=O, follow_redirects=False)
    with database.connect() as c:
        selfcheck.ensure_asset(c)   # what the next scan does
    assert presets() == before


def _wide_xlsx(rows):
    parts = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
    }
    body = ['<row r="1"><c r="A1" t="inlineStr"><is><t>vendor</t></is></c><c r="B1" t="inlineStr"><is><t>model</t></is></c></row>']
    body += [f'<row r="{i}"><c r="A{i}" t="inlineStr"><is><t>Cisco</t></is></c><c r="B{i}" t="inlineStr"><is><t>N9K-{i}</t></is></c></row>'
             for i in range(2, rows + 2)]
    parts["xl/worksheets/sheet1.xml"] = ('<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                                         f'<dimension ref="A1:XFD{rows + 1}"/><sheetData>' + "".join(body) + "</sheetData></worksheet>")
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in parts.items():
            z.writestr(k, v)
    return b.getvalue()


def test_sheet_claiming_16384_columns_is_read_quickly():
    t = time.time()
    _, rows, _, _ = importer.read("inv.xlsx", _wide_xlsx(500))
    assert len(rows) == 500 and len(rows[0][1]) <= importer.MAX_COLS
    assert time.time() - t < 3


def test_a_file_sent_in_a_text_field_is_refused_politely(site):
    app, _ = site
    op = sign_in(app, "otto", "operator-password")
    cl = TestClient(app, raise_server_exceptions=False)
    cl.cookies = op.cookies
    r = cl.post("/assets", data={"keywords": "k"}, files={"name": ("n.txt", b"x")}, headers=O, follow_redirects=False)
    assert r.status_code < 500


def test_keywords_separated_by_semicolons_in_the_form(site):
    app, database = site
    op = sign_in(app, "otto", "operator-password")
    op.post("/assets", data={"name": "nas", "keywords": "Nasuni; Nasuni Edge", "category": "Other", "quantity": "1"},
            headers=O, follow_redirects=False)
    assert json.loads(_assets(database)[0]["keywords"]) == ["Nasuni", "Nasuni Edge"]


# ---------- second look: regressions the first fixes introduced ----------
def test_upgraded_own_package_closes_without_keeping_the_old_decision(tmp_path):
    e = Env(tmp_path, self_monitor=True)
    e.add("ps", ["o:dell:powerstoreos"], "3.6.0.0")
    vuln = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": [], "summary": "anyio flaw", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"name": "anyio"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "99"}]}]}]}
    e.set_osv({"anyio": [vuln]})
    e.scan()
    e.x("UPDATE findings SET status='risk_accepted', status_by='alice', accepted_until='2099-01-01'")
    e.set_osv({})          # the package was upgraded
    e.scan()
    assert e.q("SELECT resolved_from FROM findings") == [{"resolved_from": None}]
    e.set_osv({"anyio": [vuln]})
    e.scan()
    assert e.q("SELECT status FROM findings") == [{"status": "new"}]


def test_rejected_cve_says_so(e):
    e.add("ps", ["o:dell:powerstoreos"], "3.6.0.0")
    c1 = cve("CVE-2099-0100", one("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.0"))
    e.set_cves([c1])
    e.scan()
    e.set_cves([dict(c1, vulnStatus="Rejected", lastModified="2099-03-01T00:00:00.000")])
    e.scan()
    assert e.open() == set()
    assert "rejected" in e.q("SELECT note FROM history WHERE action='Resolved automatically'")[0]["note"]


def test_newly_listed_kev_cve_is_reported_even_when_first_seen_now(e, monkeypatch):
    e.cfg.min_severity = "HIGH"
    e.cfg.smtp_host, e.cfg.mail_to = "relay", ["t@x"]
    FakeSMTP.sent = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    e.add("ps", ["o:dell:powerstoreos"], "3.6.0.0")
    base = cve("CVE-2099-0100", one("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.0"))
    e.set_cves([base])
    e.scan()
    e.set_cves([base, cve("CVE-2099-0101", one("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.0"),
                          sev="MEDIUM", score=5.0)])
    e.set_kev(["CVE-2099-0101"], added=datetime.now().date().isoformat())   # a zero-day: published and listed today
    r = e.scan()
    assert r["kev_new"] == ["CVE-2099-0101"]
    notifier.after_scan(e.cfg, e.db, r)
    assert any("CVE-2099-0101" in body(msg) for msg in FakeSMTP.sent)


def test_osv_finding_with_a_low_severity_follows_min_severity(mail):
    cfg, database, aid = mail
    cfg.min_severity = "HIGH"
    with database.connect() as c:
        c.execute("INSERT INTO cves (id, vuln_status, description, severity) VALUES ('GHSA-low1-low1-low1','OSV','minor','LOW')")
        c.execute("INSERT INTO findings (asset_id, cve_id, confidence, first_seen, last_seen) "
                  "VALUES (?,'GHSA-low1-low1-low1','confirmed','x','x')", (aid,))
    assert notifier.after_scan(cfg, database, {"status": "ok", "scan_id": 1, "kev_new": [], "warnings": []}) is False


def test_v6_upgrade_unpins_even_after_a_version_change(e):
    aid = e.add("r740s", ["o:dell:idrac9_firmware", "o:dell:emc_idrac9_firmware@6.10"], "7.00")
    e.x("UPDATE assets SET preset='dell-idrac9' WHERE id=?", aid)
    e.x("PRAGMA user_version = 5")
    dbm.Database(e.cfg.db_path)
    assert json.loads(e.q("SELECT identifiers FROM assets")[0]["identifiers"]) == \
        ["o:dell:idrac9_firmware", "o:dell:emc_idrac9_firmware"]


def test_a_file_in_the_identifiers_field_is_refused_politely(site):
    app, _ = site
    op = sign_in(app, "otto", "operator-password")
    cl = TestClient(app, raise_server_exceptions=False)
    cl.cookies = op.cookies
    r = cl.post("/assets", data={"keywords": "k"}, files={"identifiers": ("i.txt", b"x")}, headers=O, follow_redirects=False)
    assert r.status_code < 500


# ---------- third look: why a finding went (Cisco, shared keywords) ----------
from vunscan.scanner import CISCO_MARK, store_cisco_cve  # noqa: E402

ADV = {"url": "", "published": "2099-01-01", "updated": "2099-01-02", "title": "Cisco flaw", "score": 8.6, "severity": "HIGH"}

def match(e, extra):
    with e.db.connect() as c:
        assets = c.execute("SELECT * FROM assets WHERE active=1").fetchall()
    return Scanner(e.cfg, e.db)._match(assets, extra)

def hit(cid):
    return {cid: ("confirmed", [CISCO_MARK + "x: nx-os 9.4(2) is affected"], "9.4(3)")}

def test_cisco_only_finding_comes_back_for_review_after_its_identifier_returns(e):
    # Conservative by design: only an NVD software identifier is certain enough to bring a decision back.
    aid = e.add("sw", ["o:cisco:nx-os", "h:cisco:mds_9132t"], "9.4(2)")
    with e.db.connect() as c:
        store_cisco_cve(c, "CVE-2099-7001", ADV)
    match(e, {aid: hit("CVE-2099-7001")})
    e.x("UPDATE findings SET status='risk_accepted', status_by='alice', accepted_until='2099-01-01'")
    e.x("UPDATE assets SET identifiers=? WHERE id=?", json.dumps(["h:cisco:mds_9132t"]), aid)  # identifier removed
    match(e, {})          # no Cisco query for this asset any more
    f = e.q("SELECT status, resolved_from FROM findings")[0]
    note = e.q("SELECT note FROM history WHERE action='Resolved automatically'")[0]["note"]
    e.x("UPDATE assets SET identifiers=? WHERE id=?", json.dumps(["o:cisco:nx-os", "h:cisco:mds_9132t"]), aid)
    match(e, {aid: hit("CVE-2099-7001")})
    assert f["resolved_from"] is None, (f, note)
    assert e.q("SELECT status FROM findings") == [{"status": "new"}]

def test_cisco_version_change_restores_decision(e):
    # NVD knows the CVE but links it to a product key this asset does not name (another asset does)
    e.set_cves([cve("CVE-2099-7002", one("cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", versionEndExcluding="17.9"))])
    aid = e.add("sw", ["o:cisco:nx-os"], "9.4(2)")
    e.add("rtr", ["o:cisco:ios_xe"], "17.12")
    e.scan()
    match(e, {aid: hit("CVE-2099-7002")})
    e.x("UPDATE findings SET status='risk_accepted', status_by='alice', accepted_until='2099-01-01'")
    e.x("UPDATE assets SET version='9.4(3)' WHERE id=?", aid)      # upgraded: Cisco no longer lists it
    match(e, {aid: {}})
    f = e.q("SELECT status, resolved_from FROM findings WHERE asset_id=?", aid)[0]
    note = e.q("SELECT note FROM history WHERE action='Resolved automatically'")[0]["note"]
    assert f["resolved_from"] is None, (f, note)

def test_keyword_reworded_second_asset_remembers(e):
    c1 = cve("CVE-2099-7003", one("cpe:2.3:a:acme:other:*:*:*:*:*:*:*:*", versionEndExcluding="2.0"), desc="flaw in foo widget")
    e.set_cves([c1])
    a = e.add("a", [], keywords=["foo widget"])
    b = e.add("b", [], keywords=["foo widget"])
    e.add("c", ["a:acme:other"], "3.0")       # watches the product NVD names (not affected)
    e.scan()
    assert {r["asset_id"] for r in e.q("SELECT asset_id FROM findings")} == {a, b}
    e.x("UPDATE findings SET status='risk_accepted', status_by='alice', accepted_until='2099-01-01'")
    c2 = dict(c1, descriptions=[{"lang": "en", "value": "flaw in another thing"}], lastModified="2099-03-01T00:00:00.000")
    e.set_cves([c2])
    e.scan()
    rows = e.q("SELECT asset_id, status, resolved_from FROM findings ORDER BY asset_id")
    notes = [r["note"] for r in e.q("SELECT note FROM history WHERE action='Resolved automatically' ORDER BY finding_id")]
    assert rows[0]["resolved_from"] == rows[1]["resolved_from"], (rows, notes)


# ---------- fourth look: removal judged per finding, not per group ----------
IDRAC = "cpe:2.3:o:dell:idrac9_firmware:*:*:*:*:*:*:*:*"

def accept(e):
    e.x("UPDATE findings SET status='risk_accepted', status_by='alice', accepted_until='2099-01-01'")

def notes(e):
    return [r["note"] for r in e.q("SELECT note FROM history WHERE action='Resolved automatically'")]

def test_identifier_removed_keeps_decision_without_any_scan_history(e):
    aid = e.add("srv", ["o:dell:idrac9_firmware", "o:dell:emc_idrac9_firmware"], "6.10")
    e.set_cves([cve("CVE-2099-0002", one(IDRAC, versionEndExcluding="7.0"))])
    e.scan(); accept(e)
    e.x("UPDATE assets SET identifiers=? WHERE id=?", json.dumps(["o:dell:emc_idrac9_firmware"]), aid)
    e.scan()
    f = e.q("SELECT resolved_from FROM findings")[0]
    assert (f["resolved_from"] or "").split("@")[0] == "risk_accepted", (f, notes(e))

def test_nvd_change_plus_unrelated_key_removal_keeps_decision(e):
    aid = e.add("srv", ["o:dell:idrac9_firmware"], "6.10", keywords=["unrelated thing"])
    e.set_cves([cve("CVE-2099-0002", one(IDRAC, versionEndExcluding="7.0"))])
    e.scan(); accept(e)
    e.x("UPDATE assets SET keywords='[]' WHERE id=?", aid)   # unrelated keyword removed
    e.set_cves([cve("CVE-2099-0002", one("cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", versionEndExcluding="17.9"),
                    lm="2099-03-01T00:00:00.000")])           # NVD moves the record to another product
    e.x("UPDATE cves SET fetched_at=?", (datetime.now(timezone.utc) - timedelta(days=8)).isoformat())
    e.scan()
    f = e.q("SELECT status, resolved_from FROM findings")[0]
    assert f["resolved_from"] is None, (f, notes(e))

def test_cisco_data_change_plus_unrelated_key_removal_keeps_decision(e):
    aid = e.add("sw", ["o:cisco:nx-os", "h:cisco:mds_9132t"], "9.4(2)", keywords=["foo"])
    with e.db.connect() as c:
        store_cisco_cve(c, "CVE-2099-7001", ADV)
    match(e, {aid: hit("CVE-2099-7001")}); accept(e)
    e.x("UPDATE assets SET keywords='[]' WHERE id=?", aid)
    match(e, {aid: {}})                                       # Cisco revised its advisory: not affected
    f = e.q("SELECT resolved_from FROM findings")[0]
    assert f["resolved_from"] is None, (f, notes(e))

def test_held_cisco_finding_closing_later_does_not_keep_a_decision(e):
    # Cisco errored in the scan that saw the removal: its earlier findings are kept (as _cisco does)
    aid = e.add("sw", ["o:cisco:nx-os", "o:cisco:nx-os_extra", "h:cisco:mds_9132t"], "9.4(2)")
    with e.db.connect() as c:
        store_cisco_cve(c, "CVE-2099-7001", ADV)
    match(e, {aid: hit("CVE-2099-7001")}); accept(e)
    e.x("UPDATE assets SET identifiers=? WHERE id=?", json.dumps(["o:cisco:nx-os_extra", "h:cisco:mds_9132t"]), aid)
    match(e, {aid: hit("CVE-2099-7001")})                     # held over from before (Cisco error)
    match(e, {aid: {}})                                       # now it goes
    f = e.q("SELECT resolved_from FROM findings")[0]
    assert f["resolved_from"] is None, (f, notes(e))

def test_identifier_removed_and_version_changed_note(e):
    aid = e.add("srv", ["o:dell:idrac9_firmware", "o:dell:emc_idrac9_firmware"], "6.10")
    e.set_cves([cve("CVE-2099-0002", one(IDRAC, versionEndExcluding="7.0"))])
    e.scan(); accept(e)
    e.x("UPDATE assets SET identifiers=?, version='6.20' WHERE id=?", json.dumps(["o:dell:emc_idrac9_firmware"]), aid)
    e.scan()
    assert "NVD" not in notes(e)[0], notes(e)


# ---------- fifth look: Cisco ASA, several Cisco OSes, long hardware names ----------
def chit(cid, os="asa 9.16.1"):
    return {cid: ("confirmed", [CISCO_MARK + f"x: {os} is affected"], "9.16.4")}

def test_asa_cisco_data_change_is_not_a_removal(e):
    # NVD's ASA/FTD/FMC CPEs are part "a", not "o": Cisco line never counts as present
    aid = e.add("fw", ["a:cisco:adaptive_security_appliance_software"], "9.16.1")
    with e.db.connect() as c:
        store_cisco_cve(c, "CVE-2099-7101", ADV)
    match(e, {aid: chit("CVE-2099-7101")}); accept(e)
    match(e, {aid: {}})          # Cisco revised: not affected (nothing removed from the group)
    f = e.q("SELECT resolved_from FROM findings")[0]
    assert f["resolved_from"] is None, (f, notes(e))

def test_cisco_os_removed_while_other_cisco_os_stays_is_reviewed_again(e):
    aid = e.add("sw", ["o:cisco:ios_xe", "o:cisco:ios"], "17.3.1")
    with e.db.connect() as c:
        store_cisco_cve(c, "CVE-2099-7102", ADV)
    match(e, {aid: chit("CVE-2099-7102", "iosxe 17.3.1")}); accept(e)
    e.x("UPDATE assets SET identifiers=? WHERE id=?", json.dumps(["o:cisco:ios"]), aid)
    match(e, {aid: {}})          # ios_xe query gone: a Cisco-only finding is not judged a removal (conservative)
    f = e.q("SELECT resolved_from FROM findings")[0]
    assert f["resolved_from"] is None, (f, notes(e))

HW = "cpe:2.3:h:cisco:mds_9132t_32-gbps_multilayer_fabric_switch:-:*:*:*:*:*:*:*"

def test_hardware_long_name_nvd_change_is_not_a_removal(e):
    e.add("mds", ["o:cisco:nx-os", "h:cisco:mds_9132t"], "9.4(2)")
    e.set_cves([cve("CVE-2099-7103", one(HW))])
    e.scan()
    assert e.q("SELECT matched FROM findings")[0]["matched"] == HW
    accept(e)
    e.set_cves([cve("CVE-2099-7103", one("cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", versionEndExcluding="17.9"),
                    lm="2099-03-01T00:00:00.000")])
    e.x("UPDATE cves SET fetched_at=?", (datetime.now(timezone.utc) - timedelta(days=8)).isoformat())
    e.scan()
    f = e.q("SELECT status, resolved_from FROM findings")[0]
    assert f["resolved_from"] is None, (f, notes(e))


# ---------- sixth look: last identifier removed, keyword notes, odd match records ----------
from vunscan import scanner  # noqa: E402

def test_cisco_only_last_identifier_removed_keeps_decision(e):
    aid = e.add("sw", ["o:cisco:nx-os"], "9.4(2)")
    with e.db.connect() as c:
        store_cisco_cve(c, "CVE-2099-7001", ADV)
    match(e, {aid: hit("CVE-2099-7001")}); accept(e)
    e.x("UPDATE assets SET identifiers='[]' WHERE id=?", aid)
    match(e, {})
    f = e.q("SELECT resolved_from FROM findings")[0]
    e.x("UPDATE assets SET identifiers=? WHERE id=?", json.dumps(["o:cisco:nx-os"]), aid)
    match(e, {aid: hit("CVE-2099-7001")})
    print(f, notes(e), e.q("SELECT status FROM findings"))
    assert f["resolved_from"] is None   # expected by the conservative rule

def test_keyword_only_last_keyword_removed_keeps_decision(e):
    aid = e.add("k", [], keywords=["fooware"])
    c1 = cve("CVE-2099-8001", [], desc="fooware is broken")
    c1["vulnStatus"] = "Awaiting Analysis"
    e.set_cves([c1]); e.scan(); assert e.open() == {"CVE-2099-8001"}
    accept(e)
    e.x("UPDATE assets SET keywords='[]' WHERE id=?", aid)
    e.add("other", ["o:x:y"], "1")   # inventory not empty
    e.scan()
    f = e.q("SELECT resolved_from FROM findings")[0]
    print(f, notes(e))
    assert f["resolved_from"] is None

def test_keyword_removed_other_keyword_stays_note(e):
    aid = e.add("k", [], keywords=["fooware", "barware"])
    c1 = cve("CVE-2099-8002", [], desc="fooware is broken")
    c1["vulnStatus"] = "Awaiting Analysis"
    e.set_cves([c1]); e.scan(); assert e.open() == {"CVE-2099-8002"}
    accept(e)
    e.x("UPDATE assets SET keywords=? WHERE id=?", json.dumps(["barware"]), aid)
    e.scan()
    f = e.q("SELECT resolved_from FROM findings")[0]
    print(f, notes(e))
    assert f["resolved_from"] is None
    assert "keyword" in notes(e)[0].lower(), notes(e)

@pytest.mark.parametrize("matched", [None, "", "\n", "cpe:2.3:", "cpe:2.3:a", "junk", "cpe:2.3:A:V:P\n",
                                     "cpe:2.3:a:v:p\\:q:*", "cpe:2.3:*:v:p"])
def test_no_exception(e, matched):
    f = {"matched": matched, "confidence": "confirmed", "cve_id": "x"}
    r = scanner.sources_removed(None, f, set())
    print(repr(matched), r)

def test_case_and_escape():
    f = {"matched": "cpe:2.3:A:Vendor:Prod:*", "confidence": "confirmed"}
    assert scanner.sources_removed(None, f, {"a:vendor:prod"}) is False
    i = cpe.Identity.parse("cpe:2.3:a:v:p\\:q:1")
    f = {"matched": "cpe:2.3:a:v:p\\:q:*:*", "confidence": "confirmed"}
    assert scanner.sources_removed(None, f, {i.key.lower()}) is False
