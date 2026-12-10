"""Repros for line review lr1."""
import warnings
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from vunscan import accounts, db as dbm, health
from vunscan.config import Config
from vunscan.web import create_app, LoginThrottle

from test_accounts import O, SECRET, sign_in, site  # noqa: F401

warnings.filterwarnings("ignore", category=DeprecationWarning)
HTML = {"accept": "text/html"}


def _scans(database, warnings_text, n=3):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    with database.connect() as c:
        for i in range(n):
            t = (now - timedelta(minutes=10 * (n - i))).isoformat()
            c.execute("INSERT INTO scans (started_at, finished_at, trigger, status, warnings) VALUES (?,?,?,?,?)",
                      (t, t, "manual", "ok", warnings_text))


def test_1_source_failing_breaks_every_page(site):
    app, database = site
    _scans(database, "Advisory feed 'Dell': timed out")
    h = health.check(database)
    print("\nproblems:", h["problems"])
    sign_in(app, "zoe", "viewer-password")
    v = TestClient(app, raise_server_exceptions=False)
    v.post("/login", data={"name": "zoe", "password": "viewer-password"}, headers=O)
    for p in ("/", "/findings", "/account"):
        r = v.get(p)
        print(p, r.status_code)
    assert v.get("/").status_code == 200


def test_2_static_prefix_bypass_shows_layout_to_anonymous(site):
    app, database = site
    _scans(database, "", n=1)
    anon = TestClient(app)
    r = anon.get("/staticx", headers=HTML, follow_redirects=False)
    print("\n/staticx anonymous:", r.status_code, "| login redirect?", r.headers.get("location"))
    print("contains Sign Out form:", 'action="/logout"' in r.text, "| last scan link:", 'href="/scans"' in r.text,
          "| health text:", "Healthy" in r.text or "Email not set up" in r.text)
    r2 = anon.get("/nothere", headers=HTML, follow_redirects=False)
    print("/nothere anonymous:", r2.status_code, r2.headers.get("location"))
    assert r.status_code in (303, 401)


def test_3_next_loses_query_string(site):
    app, _ = site
    anon = TestClient(app)
    r = anon.get("/findings?status=all&asset=3", follow_redirects=False)
    print("\nredirect:", r.headers["location"])
    assert "status" in r.headers["location"]


def test_4_unicode_name_in_open_access_loops(tmp_path):
    cfg = Config(data_dir=tmp_path, secret_key=SECRET, open_access=True)
    app = create_app(cfg)
    c = TestClient(app)
    r = c.post("/login", data={"name": "jörg"}, headers=O, follow_redirects=False)
    print("\nlogin ->", r.status_code, r.headers["location"], "| set-cookie:", r.headers.get("set-cookie")[:60])
    # refused with a clear reason, instead of signing in and looping on "your session ended"
    assert "error=badname" in r.headers["location"]
    assert "letters, digits" in c.get(r.headers["location"]).text
    assert "error=expired" not in c.get("/", follow_redirects=False).headers.get("location", "")


def test_5_login_name_cookie_unicode(site):
    app, _ = site
    c = TestClient(app)
    r = c.post("/login", data={"name": "jörg", "password": "x"}, headers=O, follow_redirects=False)
    print("\nset-cookie:", r.headers.get("set-cookie"))
    page = c.get(r.headers["location"]).text
    import re
    print("username field:", re.search(r'id="name"[^>]*value="([^"]*)"', page).group(1))
    assert 'value="jörg"' in page


def test_6_address_cap_gives_no_warning():
    t = [1000.0]
    th = LoginThrottle(now=lambda: t[0])
    for i in range(19):
        assert th.attempt("1.2.3.4", f"user{i % 4}") == 0   # 19 wrong tries spread over 4 names
    assert th.attempt("1.2.3.4", "alice") == 0
    print("\nafter 20th wrong try: tries_left(alice) =", th.tries_left("1.2.3.4", "alice"),
          "-> page says", "wrong1" if th.tries_left("1.2.3.4", "alice") == 1 else "wrong (no warning)")
    print("next try for alice waits", th.wait("1.2.3.4", "alice"), "s")


def test_7_password_change_failures_feed_global_login_cap(site):
    app, database = site
    t = [1000.0]
    for i in range(30):   # 30 failures from 30 addresses: the global cap
        pass
    th = LoginThrottle(now=lambda: t[0])
    th.attempt("pw:zoe")             # zoe mistypes her current password once on /account
    for i in range(29):
        th.attempt(f"10.0.0.{i}", "admin")
    print("\nlogin wait for zoe's colleague at 10.9.9.9:", th.wait("10.9.9.9", "bob"),
          "| '*' entries:", len(th.fails["*"]))
    print("pw-change wait for zoe now:", th.wait("pw:zoe"))


def test_8_succeeded_pops_someone_elses_global_entry():
    t = [1000.0]
    th = LoginThrottle(now=lambda: t[0])
    th.attempt("A", "alice")          # alice's correct try, counted until it succeeds
    th.attempt("B", "admin")          # meanwhile an attacker's wrong try lands
    th.succeeded("A", "alice")        # pops the LAST '*' entry: the attacker's
    print("\n'*' after:", th.fails.get("*"))


def test_9_admin_reset_does_not_lift_pause(site):
    app, database = site
    c = TestClient(app)
    for _ in range(5):
        r = c.post("/login", data={"name": "zoe", "password": "wrong-wrong"}, headers=O, follow_redirects=False)
    r = c.post("/login", data={"name": "zoe", "password": "wrong-wrong"}, headers=O, follow_redirects=False)
    page = c.get(r.headers["location"]).text
    import re
    print("\n6th try:", r.headers["location"], "|", re.search(r"Too many[^<]*", page).group(0))
    admin = sign_in(app, "admin", "first-admin-pw")
    zid = admin.get("/api/whoami") and None
    with database.connect() as cn:
        zid = cn.execute("SELECT id FROM users WHERE name='zoe'").fetchone()[0]
    admin.post(f"/people/{zid}", data={"action": "reset"}, headers=O, follow_redirects=False)
    pw = re.search(r'id="issued-pw-\d+">([^<]+)<', admin.get("/people").text).group(1)
    r = c.post("/login", data={"name": "zoe", "password": pw}, headers=O, follow_redirects=False)
    print("after admin reset, zoe with her NEW password ->", r.headers["location"])
    assert "error" not in r.headers["location"]


def test_10_two_resets_before_page_load_lose_first_password(site):
    app, database = site
    import re
    admin = sign_in(app, "admin", "first-admin-pw")
    with database.connect() as cn:
        accounts.add(cn, "bob", "bob-password-1", "operator")
        ids = {r["name"]: r["id"] for r in cn.execute("SELECT id, name FROM users")}
    # two tabs: reset zoe, then reset bob, each POST answered with a redirect (not yet followed)
    admin.post(f"/people/{ids['zoe']}", data={"action": "reset"}, headers=O, follow_redirects=False)
    admin.post(f"/people/{ids['bob']}", data={"action": "reset"}, headers=O, follow_redirects=False)
    p1 = admin.get("/people").text
    p2 = admin.get("/people").text
    print("\ntab 1 shows:", re.findall(r"Password reset for (\w+)", p1), "| tab 2 shows:", re.findall(r"Password reset for (\w+)", p2))
    assert "Password reset for zoe" in p1 + p2


def test_11_filters(site):
    app, database = site
    t = dbm.now()
    with database.connect() as cn:
        cn.execute("INSERT INTO assets (name,created_at,updated_at) VALUES ('sw',?,?)", (t, t))
        cn.execute("INSERT INTO cves (id, description, kev) VALUES ('CVE-2026-1001','buffer overflow',0)")
        cn.execute("INSERT INTO findings (asset_id,cve_id,confidence,first_seen,last_seen) VALUES (1,'CVE-2026-1001','confirmed',?,?)", (t, t))
    v = sign_in(app, "zoe", "viewer-password")
    import csv, io
    n = lambda q: len(list(csv.reader(io.StringIO(v.get("/findings.csv?" + q).text)))) - 1
    print("\nall:", n(""), "| kev=0:", n("kev=0"), "| q=100%:", n("q=100%25"), "| q=_:", n("q=_"))


def test_12_total_from_a_later_snapshot(site, monkeypatch):
    """The scan process closes findings between the page query and the COUNT."""
    app, database = site
    import sqlite3, re
    t = dbm.now()
    with database.connect() as cn:
        cn.execute("INSERT INTO assets (name,created_at,updated_at) VALUES ('sw',?,?)", (t, t))
        for i in range(1200):
            cn.execute("INSERT INTO cves (id) VALUES (?)", (f"CVE-2026-{i:05d}",))
            cn.execute("INSERT INTO findings (asset_id,cve_id,confidence,first_seen,last_seen) VALUES (1,?,'confirmed',?,?)", (f"CVE-2026-{i:05d}", t, t))
    real = sqlite3.connect
    def connect(*a, **k):
        conn = real(*a, **k)
        def trace(sql):
            if sql.startswith("SELECT COUNT(*) FROM (SELECT f.*"):
                other = real(database.path); other.execute("UPDATE findings SET status='resolved' WHERE id > 500"); other.commit(); other.close()
        conn.set_trace_callback(trace)
        return conn
    v = sign_in(app, "zoe", "viewer-password")
    monkeypatch.setattr(sqlite3, "connect", connect)
    page = v.get("/findings").text
    rows = page.count('href="/findings/')
    print("\nrow links on page:", rows, "| total text:", re.findall(r"muted small push\">([^<]*)<", page))
