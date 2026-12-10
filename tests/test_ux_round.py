"""UX audit round: behaviour fixes that a person would notice. Each test fails on the code before the fix."""
from pathlib import Path

import pytest

from test_accounts import O, sign_in, site  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parent.parent
HTML = {"accept": "text/html,application/xhtml+xml"}


@pytest.mark.parametrize("url", ["/findings/99999", "/findings/abc", "/assets/99999/edit",
                                 "/assets/99999999999999999999/edit", "/no-such-page"])
def test_broken_link_gets_a_page_not_json(site, url):
    app, _ = site
    c = sign_in(app, "admin", "first-admin-pw")
    r = c.get(url, headers=HTML)
    assert r.status_code == 404
    assert "text/html" in r.headers["content-type"], r.text[:80]
    assert "Not found" in r.text and 'href="/"' in r.text


def test_scripts_still_get_json_404(site):
    app, _ = site
    c = sign_in(app, "admin", "first-admin-pw")
    r = c.get("/findings/99999")
    assert r.status_code == 404 and r.headers["content-type"].startswith("application/json")


def test_viewer_is_not_told_to_tick_rows(site):
    app, _ = site
    r = sign_in(app, "zoe", "viewer-password").get("/findings")
    assert "Tick rows" not in r.text and "Select rows" not in r.text
    r = sign_in(app, "admin", "first-admin-pw").get("/findings")
    assert "Tick rows" in r.text


def test_empty_filter_result_offers_clear_filters(site):
    app, _ = site
    r = sign_in(app, "admin", "first-admin-pw").get("/findings?q=zzz-nothing")
    assert "Clear Filters" in r.text and "<h3>" not in r.text.split("No findings")[0][-40:]


JS = (ROOT / "vunscan/static/app.js").read_text()
CSS = (ROOT / "vunscan/static/app.css").read_text()


def test_sheet_closes_only_on_a_press_that_starts_and_ends_outside():
    assert "sheet.addEventListener('click', e => { if (e.target === sheet) sheet.close(); });" not in JS
    assert "downOutside" in JS


def test_scan_end_does_not_reload_under_an_open_window():
    poll = JS[JS.index("function pollScan"):]
    assert "location.reload(); }" not in poll.split("catch")[0]
    assert "dialog[open]" in JS


def test_bulk_update_never_uses_alert_and_always_confirms():
    bulk = JS[JS.index("// ---------- bulk select"):JS.index("// ---------- asset form")]
    assert "alert(" not in bulk
    assert "return send({ ids, status, note: '' })" not in bulk


def test_content_is_centred_and_inline_controls_have_a_gap():
    main = next(l for l in CSS.splitlines() if l.startswith("main{"))
    assert "margin-inline:auto" in main
    assert "form.inline{display:inline-flex;align-items:center;gap:" in CSS


def test_blank_password_is_refused():
    from vunscan import accounts
    with pytest.raises(accounts.AccountError):
        accounts.check_password(" " * 12)


def test_reloading_after_reset_does_not_issue_another_password(site):
    app, database = site
    from vunscan import accounts
    ed = sign_in(app, "admin", "first-admin-pw")
    with database.connect() as c:
        uid = accounts.find(c, "zoe")["id"]
        before = accounts.find(c, "zoe")["pw_hash"]
    r = ed.post(f"/people/{uid}", data={"action": "reset"}, headers=O, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/people"   # a reload repeats the GET, not the reset
    with database.connect() as c:
        after = accounts.find(c, "zoe")["pw_hash"]
    ed.get("/people")
    with database.connect() as c:
        assert accounts.find(c, "zoe")["pw_hash"] == after != before


def test_colleague_on_the_same_address_is_not_locked_out():
    from vunscan.web import LoginThrottle
    th = LoginThrottle()
    for _ in range(5):
        th.attempt("10.0.0.5", "omar")
    assert th.wait("10.0.0.5", "omar") > 0
    assert th.wait("10.0.0.5", "dana") == 0


def test_form_post_after_session_end_returns_to_the_page_not_the_post_url(site):
    app, _ = site
    from fastapi.testclient import TestClient
    c = TestClient(app)
    c.cookies.set("vunscan_user", "stale")
    r = c.post("/account/password", data={"current": "x"}, headers={**O, "referer": "http://testserver/account"},
               follow_redirects=False)
    loc = r.headers["location"]
    assert "next=%2Faccount&" in loc + "&" and "error=expired" in loc


def test_offline_product_search_says_it_did_not_search(site, tmp_path):
    from vunscan.config import Config
    from vunscan.sources.feeds import Feeds, SearchUnavailable
    with pytest.raises(SearchUnavailable):
        Feeds(Config(data_dir=tmp_path, offline_fixtures=str(tmp_path))).search_cpe("unifi")


def test_sidebar_is_not_healthy_when_email_is_off(tmp_path):
    from vunscan import db as dbm, health
    database = dbm.Database(tmp_path / "v.db")
    h = health.check(database, email_on=False)
    assert "email_off" in h["notes"] and "email_off" not in h["problems"]   # the app says so; monitors aren't paged


def test_settings_says_email_is_off_and_test_button_waits(site):
    app, _ = site
    page = sign_in(app, "admin", "first-admin-pw").get("/settings").text
    assert "Email is off" in page and "[email]" in page
    assert 'disabled title="Turn email on first"' in page


def test_test_email_says_it_is_a_test(tmp_path):
    from vunscan import db as dbm, notifier
    from vunscan.config import Config
    database = dbm.Database(tmp_path / "v.db")
    _, html, _ = notifier.render_digest(Config(data_dir=tmp_path), database, [], {"test": True})
    assert "not a real alert" in html and "Scheduled scan" not in html


def test_product_names_are_readable():
    from vunscan import names
    assert names.product_name("o:ui:unifi_os@{v}") == "Ubiquiti UniFi OS"
    assert names.product_name("a:zohocorp:manageengine_servicedesk_plus@{v}#{u}") == "ManageEngine ServiceDesk Plus"
    assert names.product_name("o:cisco:nx-os") == "Cisco NX-OS"
    assert names.product_name("h:cisco:{hw}").startswith("Cisco hardware model")


def test_new_presets_are_guessed_from_spreadsheet_text():
    from vunscan import presets
    assert presets.guess("Ubiquiti", "UDM Pro")["key"] == "unifi-os"
    assert presets.guess("Ubiquiti", "UniFi Network Application")["key"] == "unifi-network"
    assert presets.guess("Zoho", "ServiceDesk Plus")["key"] == "sdp"
    assert presets.guess("Fortinet", "FortiGate 100F")["key"] == "fortios"
    assert presets.guess("Cisco", "9132T")["key"] == "cisco-mds"
    assert presets.guess("Cisco", "Unified Computing System") is None or presets.guess("Cisco", "Unified Computing System")["key"] != "unifi-os"


def test_quick_add_refuses_update_equal_to_version_and_drops_stray_update(site):
    app, database = site
    c = sign_in(app, "admin", "first-admin-pw")
    r = c.post("/api/assets/quick", json={"product": "sdp", "version": "14.8", "version_update": "14.8"}, headers=O)
    assert r.status_code == 400 and "Build" in r.json()["error"]
    r = c.post("/api/assets/quick", json={"product": "unifi-os", "version": "6.0.17", "version_update": "6.0.17"}, headers=O)
    assert r.status_code == 200
    with database.connect() as db:
        assert db.execute("SELECT version_update FROM assets WHERE id=?", (r.json()["id"],)).fetchone()[0] == ""


def test_catalog_gives_names_not_codes_and_says_which_products_have_a_build(site):
    app, _ = site
    prods = {p["key"]: p for p in sign_in(app, "admin", "first-admin-pw").get("/api/catalog").json()["products"]}
    assert prods["unifi-os"]["names"] == ["Ubiquiti UniFi OS"]
    assert prods["sdp"]["uses_update"] and prods["sdp"]["update_label"] == "Build"
    assert not prods["unifi-os"]["uses_update"]


def test_edit_page_puts_the_version_first_and_folds_the_rest(site):
    app, database = site
    c = sign_in(app, "admin", "first-admin-pw")
    aid = c.post("/api/assets/quick", json={"product": "unifi-os", "version": "6.0.17"}, headers=O).json()["id"]
    page = c.get(f"/assets/{aid}/edit").text
    assert page.index('id="version"') < page.index('id="presets"') < page.index('id="idents"')
    assert 'class="form-section fold"' in page and "Ubiquiti UniFi OS" in page
    assert 'id="update-field" hidden' in page          # UniFi OS versions have no second part


def test_rejected_edit_keeps_when_the_version_was_confirmed(site):
    app, database = site
    c = sign_in(app, "admin", "first-admin-pw")
    aid = c.post("/api/assets/quick", json={"product": "unifi-os", "version": "6.0.17"}, headers=O).json()["id"]
    c.post(f"/assets/{aid}/checked", headers=O)
    page = c.post(f"/assets/{aid}", data={"name": "x", "identifiers": "", "keywords": ""}, headers=O).text
    assert "Last confirmed never" not in page and "Last confirmed" in page


def test_import_reads_common_header_spellings_and_version_prefixes(tmp_path):
    from vunscan import db as dbm, importer
    database = dbm.Database(tmp_path / "v.db")
    csv = ("Vendor,Model No.,FW Ver.,Qty\n"
           "Dell,PowerEdge R750,ESXi 8.0 U2,2\n"
           "HPE,ProLiant DL380 Gen10,iLO 5 v2.72,1\n"
           "Ubiquiti,UDM Pro,6.0.17,2\n").encode()
    plan = importer.plan(database, "inv.csv", csv)
    rows = {r.values["model"]: r for r in plan.rows}
    assert set(plan.columns) >= {"model", "version"}
    assert rows["ProLiant DL380 Gen10"].values["version"] == "2.72"
    assert any("ESXi" in n and "checked as" in n for n in rows["PowerEdge R750"].notes)   # an ESXi version on an iDRAC row
    assert rows["UDM Pro"].values["_preset"] == "unifi-os" and rows["UDM Pro"].action == "add"
