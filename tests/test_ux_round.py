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
