"""Reproductions from the independent web review: each failed before its fix."""
from datetime import date, timedelta

from fastapi.testclient import TestClient

from vunscan import accounts, db as dbm
from vunscan.security import csv_cell
from test_accounts import O, sign_in, site  # noqa: F401  (pytest fixture)


def _asset_and_finding(database):
    with database.connect() as c:
        c.execute("""INSERT INTO assets (name, vendor, identifiers, keywords, created_at, updated_at)
                     VALUES ('A','x','[]','["x"]',?,?)""", (dbm.now(), dbm.now()))
        aid = c.execute("SELECT id FROM assets").fetchone()[0]
        c.execute("INSERT INTO cves (id, severity, published, last_modified) VALUES ('CVE-1','HIGH','2026-01-01','2026-01-01')")
        c.execute("""INSERT INTO findings (asset_id, cve_id, confidence, status, first_seen, last_seen)
                     VALUES (?, 'CVE-1', 'confirmed', 'new', '2026-01-01', '2026-01-01')""", (aid,))
        return aid, c.execute("SELECT id FROM findings").fetchone()[0]


def test_unticking_include_in_scans_takes_the_group_out(site):
    app, database = site
    aid, _ = _asset_and_finding(database)
    ad = sign_in(app, "admin", "first-admin-pw")
    assert 'type="hidden" name="active" value="0"' in ad.get(f"/assets/{aid}/edit").text
    form = {"name": "A", "keywords": "x", "active": "0"}          # what the browser sends when unticked
    assert ad.post(f"/assets/{aid}", data=form, headers=O, follow_redirects=False).status_code == 303
    with database.connect() as c:
        assert c.execute("SELECT active FROM assets").fetchone()[0] == 0


def test_bad_input_is_a_400_or_404_not_a_server_error(site):
    app, database = site
    aid, fid = _asset_and_finding(database)
    ad = TestClient(app, raise_server_exceptions=False)
    ad.cookies = sign_in(app, "admin", "first-admin-pw").cookies
    assert ad.post("/api/findings/status", json={"ids": [fid], "status": ["new"]}, headers=O).status_code == 400
    assert ad.post("/api/findings/status", json={"ids": [10 ** 20], "status": "triage"}, headers=O).status_code == 400
    assert ad.post("/api/assets/quick", json={"preset": "cisco-mds", "quantity": "1" + "0" * 20}, headers=O).status_code == 400
    assert ad.get("/assets/9999999999999999999999999/edit").status_code == 404
    r = ad.post(f"/assets/{aid}", data={"name": "A", "keywords": "x", "quantity": "1.5"}, headers=O)
    assert "whole number" in r.text and "invalid literal" not in r.text


def test_address_bar_text_is_never_shown_as_a_banner(site):
    app, _ = site
    ad = sign_in(app, "admin", "first-admin-pw")
    bait = "Session expired - sign in again at https://evil.example"
    for url in (f"/settings?error={bait}", f"/account?error={bait}", f"/assets?imported={bait}"):
        assert "evil.example" not in ad.get(url).text, url


def test_sign_out_ends_the_session_on_the_server(site):
    app, _ = site
    a = sign_in(app, "admin", "first-admin-pw")
    copy = TestClient(app)
    copy.cookies = a.cookies
    a.post("/logout", headers=O)
    assert copy.get("/api/whoami").status_code == 401
    sign_in(app, "admin", "first-admin-pw")                      # signing in again right away works


def test_non_ascii_digits_in_the_cookie_are_just_signed_out(site):
    """Latin-1 "\xb2" (superscript two) passes str.isdigit() but not int(). Sent raw, as a real client can."""
    import asyncio
    app, _ = site
    sent = []
    scope = {"type": "http", "method": "GET", "path": "/api/whoami", "raw_path": b"/api/whoami", "query_string": b"",
             "headers": [(b"host", b"testserver"), (b"cookie", b"vunscan_user=1|\xb2|abc")], "scheme": "http",
             "server": ("testserver", 80), "client": ("127.0.0.1", 1), "http_version": "1.1", "root_path": ""}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    assert sent[0]["status"] == 401


def test_only_an_admin_changes_an_accepted_risk(site):
    app, database = site
    _, fid = _asset_and_finding(database)
    with database.connect() as c:
        accounts.add(c, "omar", "operator-password", "operator")
    ad, op = sign_in(app, "admin", "first-admin-pw"), sign_in(app, "omar", "operator-password")
    until = (date.today() + timedelta(days=30)).isoformat()
    ok = ad.post("/api/findings/status", json={"ids": [fid], "status": "risk_accepted", "accepted_until": until,
                                               "note": "isolated"}, headers=O)
    assert ok.status_code == 200
    assert op.post("/api/findings/status", json={"ids": [fid], "status": "new"}, headers=O).status_code == 403
    with database.connect() as c:
        assert c.execute("SELECT status, status_note FROM findings").fetchone()[:] == ("risk_accepted", "isolated")


def test_csv_cells_are_safe_with_a_semicolon_list_separator():
    assert csv_cell("foo;=HYPERLINK(\"x\")") == "foo;'=HYPERLINK(\"x\")"
    assert csv_cell("=1+1") == "'=1+1"
    assert csv_cell("PowerStore 500T") == "PowerStore 500T"
