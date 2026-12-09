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
    r = c.post("/login", data={"name": "Ana", "password": "pw"}, headers=O, follow_redirects=False)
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
    other = TestClient(create_app(Config(data_dir=tmp_path, secret_key=SECRET, password="new")))
    other.cookies = client.cookies
    assert other.get("/api/catalog").status_code == 401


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
