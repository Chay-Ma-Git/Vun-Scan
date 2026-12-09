"""Regression tests for the security controls (see README > Security)."""
import warnings

import pytest
from fastapi.testclient import TestClient

from vunscan.config import Config
from vunscan.security import UnsafeURL, check_public_https, csv_cell, safe_next, safe_url
from vunscan.sources.advisories import parse
from vunscan.web import create_app

warnings.filterwarnings("ignore", category=DeprecationWarning)
SECRET = "x" * 40
O = {"origin": "http://testserver"}


@pytest.fixture
def client(tmp_path):
    c = TestClient(create_app(Config(data_dir=tmp_path, secret_key=SECRET, password="pw")))
    r = c.post("/login", data={"name": "admin", "password": "pw"}, headers=O, follow_redirects=False)
    assert r.status_code == 303
    return c


def test_refuses_weak_config(tmp_path):
    with pytest.raises(SystemExit):
        create_app(Config(data_dir=tmp_path, secret_key="change-me", password="pw"))
    with pytest.raises(SystemExit):
        create_app(Config(data_dir=tmp_path, secret_key=SECRET, password=""))
    create_app(Config(data_dir=tmp_path, secret_key=SECRET, password="", open_access=True))


def test_wrong_password_and_password_change_invalidate(tmp_path, client):
    r = client.post("/login", data={"name": "Bo", "password": "nope"}, headers=O, follow_redirects=False)
    assert "error" in r.headers["location"]
    assert client.get("/api/catalog").status_code == 200
    from vunscan import accounts, db as dbm
    with dbm.Database(tmp_path / "vunscan.db").connect() as c:
        accounts.set_password(c, "admin", "a-new-password")   # e.g. reset from the server
    assert client.get("/api/catalog").status_code == 401         # signed out everywhere


def test_csrf_and_logout(client):
    assert client.post("/api/products", json={"label": "a"}).status_code == 403
    assert client.post("/api/products", json={"label": "a"}, headers={"origin": "http://evil.example"}).status_code == 403
    assert client.get("/logout").status_code == 405


def test_stored_xss_and_redos_neutralised(client):
    lab = "</script><script>alert(1)</script>"
    assert client.post("/api/products", json={"label": lab, "keywords": ["k"], "match": "(a+)+$"}, headers=O).json()["ok"]
    page = client.get("/assets/new").text
    assert "</script><script>alert(1)" not in page
    prod = [p for p in client.get("/api/catalog").json()["products"] if p["label"] == lab][0]
    assert prod["key"].startswith("custom-")


def test_security_headers(client):
    h = client.get("/").headers
    assert "script-src 'self'" in h["content-security-policy"] and "unsafe-inline" not in h["content-security-policy"].split("script-src")[1].split(";")[0]
    assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"


def test_feed_ssrf_refused(client):
    for url in ["https://127.0.0.1/f", "https://10.0.0.5/f", "https://169.254.169.254/", "https://localhost/", "http://example.com/f"]:
        r = client.post("/api/feeds", json={"url": url}, headers=O)
        assert r.status_code == 400, url
    with pytest.raises(UnsafeURL):
        check_public_https("https://user:pw@example.com/", proxy_configured=False)


def test_helpers():
    assert safe_next("//evil.example") == "/" and safe_next("/\\evil") == "/" and safe_next("/findings?x=1") == "/findings?x=1"
    assert safe_url("javascript:alert(1)") == "#" and safe_url("https://a.b/") == "https://a.b/"
    assert csv_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and csv_cell("ok") == "ok" and csv_cell(5) == 5


def test_feed_parser_hardening():
    assert parse(b"<rss><channel><item><title>t</title><link>javascript:x</link></item></channel></rss>")[0]["link"] == "#"
    with pytest.raises(ValueError):
        parse(b"<!--" + b"a" * 5000 + b'--><!DOCTYPE r [<!ENTITY a "b">]><rss/>')


def test_session_expires_on_the_server(tmp_path, client, monkeypatch):
    import time as _time
    assert client.get("/api/catalog").status_code == 200
    real = _time.time
    monkeypatch.setattr(_time, "time", lambda: real() + 8 * 24 * 3600)   # 8 days later, same cookie
    assert client.get("/api/catalog").status_code == 401
    monkeypatch.setattr(_time, "time", real)
    old = client.cookies.get("vunscan_user")
    name, issued, sig = old.rsplit("|", 2)
    client.cookies.set("vunscan_user", f"{name}|{int(issued) + 10**6}|{sig}")   # tampered issue time
    assert client.get("/api/catalog").status_code == 401


def test_password_guessing_is_throttled(client):
    for _ in range(5):
        r = client.post("/login", data={"name": "x", "password": "nope"}, headers=O, follow_redirects=False)
        assert "error=wrong" in r.headers["location"]
    r = client.post("/login", data={"name": "x", "password": "pw"}, headers=O, follow_redirects=False)
    assert "error=wait" in r.headers["location"]          # even the right password waits


def test_parallel_guesses_cannot_slip_past_the_limit():
    from concurrent.futures import ThreadPoolExecutor
    from vunscan.web import LOGIN_MAX_PER_CLIENT, LoginThrottle
    th = LoginThrottle()
    with ThreadPoolExecutor(40) as pool:
        waits = list(pool.map(lambda _: th.attempt("10.0.0.5"), range(40)))
    assert waits.count(0) == LOGIN_MAX_PER_CLIENT        # only 5 of 40 simultaneous tries get through


def test_throttle_total_limit_spares_clients_that_did_not_fail():
    from vunscan.web import LOGIN_MAX_TOTAL, LOGIN_WINDOW, LoginThrottle
    t = [0.0]
    th = LoginThrottle(now=lambda: t[0])
    for i in range(LOGIN_MAX_TOTAL):
        th.failed(f"10.0.0.{i}")
    assert th.wait("10.0.0.1") > 0       # a guesser is held back
    assert th.wait("10.9.9.9") == 0      # a colleague who has not failed is not locked out
    t[0] += LOGIN_WINDOW + 1
    assert th.wait("10.0.0.1") == 0      # and it all clears after the window




def test_connected_address_must_be_public():
    import pytest
    from vunscan.security import UnsafeURL, check_peer
    check_peer("8.8.8.8", "example.org")
    for bad in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "::1", "fe80::1%eth0"):
        with pytest.raises(UnsafeURL):
            check_peer(bad, "example.org")



def test_feed_client_refuses_internal_addresses_before_connecting():
    """DNS rebinding: the address is checked before the connection opens, so nothing is sent."""
    import http.server
    import threading

    from vunscan.security import public_only_client

    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        client = public_only_client(timeout=5)
        assert hasattr(client._transport._pool, "_network_backend")   # the hook this relies on
        for host in ("127.0.0.1", "localhost"):
            with pytest.raises(UnsafeURL):
                client.get(f"http://{host}:{srv.server_port}/secret")
        assert hits == []          # the internal server never received a request
    finally:
        srv.shutdown()


@pytest.mark.skipif(not __import__("os").environ.get("VUNSCAN_NET_TESTS"), reason="needs internet (CI sets VUNSCAN_NET_TESTS)")
def test_feed_client_reaches_a_public_https_feed():
    from vunscan.security import public_only_client, tls_context
    r = public_only_client(timeout=30, verify=tls_context()).get("https://www.cisa.gov/")
    assert r.status_code < 500      # connected by IP, certificate verified against the name
