"""Named accounts, viewer role, server-side reset, HTTPS certificate loading."""
import pathlib
import re
from datetime import date, timedelta
import warnings

import pytest
from fastapi.testclient import TestClient

from vunscan import accounts, branding, db as dbm
from vunscan.__main__ import main
from vunscan.config import Config
from vunscan.web import create_app

warnings.filterwarnings("ignore", category=DeprecationWarning)
SECRET = "x" * 40
O = {"origin": "http://testserver"}


def sign_in(app, name, password):
    c = TestClient(app)
    r = c.post("/login", data={"name": name, "password": password}, headers=O, follow_redirects=False)
    assert r.status_code == 303 and "error" not in r.headers["location"], r.headers["location"]
    return c


@pytest.fixture
def site(tmp_path):
    cfg = Config(data_dir=tmp_path, secret_key=SECRET, password="first-admin-pw")
    app = create_app(cfg)
    database = dbm.Database(cfg.db_path)
    with database.connect() as c:
        accounts.add(c, "zoe", "viewer-password", "viewer")
    return app, database


def test_hashing():
    h = accounts.hash_password("correct horse")
    assert h.startswith("scrypt$") and "correct" not in h
    assert accounts.verify_password("correct horse", h)
    assert not accounts.verify_password("correct horsE", h)
    assert not accounts.verify_password("x", "garbage") and not accounts.verify_password("x", "scrypt$1$2$3$!!$!!")
    assert accounts.hash_password("same") != accounts.hash_password("same")   # salted


def test_first_start_creates_admin_once_and_refuses_without_accounts(tmp_path):
    with pytest.raises(SystemExit, match="user add"):
        create_app(Config(data_dir=tmp_path, secret_key=SECRET))
    create_app(Config(data_dir=tmp_path, secret_key=SECRET, password="pw-one"))
    create_app(Config(data_dir=tmp_path, secret_key=SECRET, password="pw-two"))   # not a second admin, not a reset
    with dbm.Database(tmp_path / "vunscan.db").connect() as c:
        assert [u["name"] for u in accounts.all_users(c)] == ["admin"]
        assert accounts.authenticate(c, "ADMIN", "pw-one") and not accounts.authenticate(c, "admin", "pw-two")


def test_unknown_name_and_wrong_password_look_the_same(site):
    c = TestClient(site[0])
    a = c.post("/login", data={"name": "nobody", "password": "x"}, headers=O, follow_redirects=False)
    b = c.post("/login", data={"name": "admin", "password": "x"}, headers=O, follow_redirects=False)
    assert "error=wrong" in a.headers["location"] and "error=wrong" in b.headers["location"]
    assert "name=" not in b.headers["location"]            # the name stays out of the address bar (history, logs)...
    page = c.get(b.headers["location"]).text
    assert 'value="admin"' in page                         # ...but is kept, so only the password is retyped
    assert "Wrong username or password" in page
    # the page shows only its own fixed messages, never text from the address bar
    assert "Send+money" not in c.get("/login?error=Send+money+to+x").text and "Send money" not in c.get("/login?error=Send+money+to+x").text


def test_viewer_sees_but_cannot_change(site):
    app, database = site
    v = sign_in(app, "ZOE", "viewer-password")        # usernames are not case-sensitive
    page = v.get("/").text
    assert "Scan Now" not in page and "data-open-add" not in page and "viewer</span>" in page
    assert v.get("/findings").status_code == 200 and v.get("/assets").status_code == 200
    for path, kw in [("/scans/run", {}), ("/api/findings/status", {"json": {"ids": [1], "status": "triage"}}),
                     ("/api/feeds", {"json": {}}), ("/people", {"data": {"name": "x"}}), ("/settings/test-email", {})]:
        assert v.post(path, headers=O, follow_redirects=False, **kw).status_code == 403, path
    assert v.get("/people", follow_redirects=False).status_code == 303      # not their page: back to the overview
    assert v.get("/api/whoami").json() == {"user": "zoe", "role": "viewer"}
    r = v.post("/account/password", data={"current": "viewer-password", "new": "a-better-password",
                                          "confirm": "a-better-password"}, headers=O, follow_redirects=False)
    assert r.headers["location"] == "/account?done=1"
    assert v.get("/api/whoami").status_code == 200           # still signed in here after the change


def test_admin_manages_people(site):
    app, database = site
    ed = sign_in(app, "admin", "first-admin-pw")
    page = ed.post("/people", data={"name": "clientperson", "role": "viewer"}, headers=O).text
    pw = re.search(r'class="mono secret"[^>]*>([^<]+)<', page).group(1)
    assert "shown only this once" in page
    assert pw not in ed.get("/people").text      # reloading shows it no more, and issues nothing new
    cp = sign_in(app, "clientperson", pw)
    assert ed.post("/people", data={"name": "ClientPerson", "role": "viewer"}, headers=O).text.count("already an account") == 1
    with database.connect() as c:
        uid = accounts.find(c, "clientperson")["id"]
        me = accounts.find(c, "admin")["id"]
    ed.post(f"/people/{uid}", data={"action": "reset"}, headers=O)
    assert cp.get("/api/whoami").status_code == 401              # a reset signs them out
    cp = TestClient(app)
    ed.post(f"/people/{uid}", data={"action": "disable"}, headers=O)
    with database.connect() as c:
        assert not accounts.find(c, "clientperson")["active"]
    assert "can&#39;t turn off your own" in ed.post(f"/people/{me}", data={"action": "disable"}, headers=O).text
    assert "at least one active admin" in ed.post(f"/people/{me}", data={"action": "role", "role": "viewer"}, headers=O).text


def test_change_password_checks(site):
    ed = sign_in(site[0], "admin", "first-admin-pw")
    def change(cur, new, conf):
        return ed.post("/account/password", data={"current": cur, "new": new, "confirm": conf},
                       headers=O, follow_redirects=False).text   # shown on the page, never in the address
    assert "not right" in change("wrong", "long-enough-1", "long-enough-1")
    assert "different" in change("first-admin-pw", "long-enough-1", "long-enough-2")
    assert "at least 10" in change("first-admin-pw", "short", "short")


def test_server_side_reset_command(tmp_path, capsys):
    cfgfile = tmp_path / "config.toml"
    cfgfile.write_text(f'[app]\nsecret_key = "{SECRET}"\ndata_dir = "{tmp_path.as_posix()}"\n', encoding="utf-8")
    run = lambda *a: main(["--config", str(cfgfile), "user", *a])
    assert run("reset-password", "nobody", "--generate") == 1
    assert run("add", "opslead", "--generate") == 0
    out = capsys.readouterr().out
    assert str(tmp_path / "vunscan.db") in out                 # always says which database it changed
    first = out.split("Password: ")[1].split()[0]
    assert "Added opslead (admin)." in out                     # first account: admin, or nobody manages people
    assert run("disable", "opslead") == 1                     # the only admin (the first account added) can't be turned off
    assert run("add", "helper", "--role", "viewer", "--generate") == 0
    assert run("role", "helper", "--role", "admin") == 0 and run("disable", "opslead") == 0
    capsys.readouterr()
    assert run("reset-password", "opslead", "--generate") == 0
    out = capsys.readouterr().out
    assert "on again" in out                                   # a turned-off account is turned back on
    new = out.split("Password: ")[1].split()[0]
    with dbm.Database(tmp_path / "vunscan.db").connect() as c:
        assert accounts.authenticate(c, "opslead", new) and not accounts.authenticate(c, "opslead", first)
    assert run("list") == 0 and "helper" in capsys.readouterr().out


def test_https_certificate_from_pfx_and_pem(tmp_path):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import pkcs12
    from vunscan import tls
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "vunscan.corp.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    pfx = tmp_path / "site.pfx"
    pfx.write_bytes(pkcs12.serialize_key_and_certificates(b"site", key, cert, None,
                                                          serialization.BestAvailableEncryption(b"pfx-pass")))
    out = tls.files(str(pfx), "", "pfx-pass", str(tmp_path))
    import ssl
    assert b"ENCRYPTED PRIVATE KEY" in pathlib.Path(out["ssl_keyfile"]).read_bytes()   # never plaintext on disk
    ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(out["ssl_certfile"], out["ssl_keyfile"],
                                                                         out["ssl_keyfile_password"])
    assert 0 <= tls.days_left(str(pfx), "pfx-pass") <= 1
    with pytest.raises(tls.TLSError, match="wrong tls_password"):
        tls.files(str(pfx), "", "nope", str(tmp_path))
    with pytest.raises(tls.TLSError, match="tls_key"):
        tls.files(out["ssl_certfile"], "", "", str(tmp_path))
    with pytest.raises(tls.TLSError, match="not found"):
        tls.files(str(tmp_path / "missing.pfx"), "", "", str(tmp_path))


def test_username_must_be_an_id_not_a_free_name(site):
    app, database = site
    with database.connect() as c:
        with pytest.raises(accounts.AccountError):
            accounts.add(c, "Jane Doe", "a-password-123", "viewer")   # a space is not a username
        accounts.add(c, "jdoe", "a-password-123", "viewer")           # this is
    ed = sign_in(app, "admin", "first-admin-pw")
    assert "username" in ed.post("/people", data={"name": "has space", "role": "viewer"}, headers=O).text.lower()


def test_build_credit_is_fixed_and_not_in_source(site):
    app, _ = site
    mark = branding.built_by()
    anon = TestClient(app)
    assert mark in anon.get("/login").text                      # decoded and shown before sign-in
    ed = sign_in(app, "admin", "first-admin-pw")
    for p in ("/", "/findings", "/people", "/settings"):
        assert mark in ed.get(p).text
    # the brand literal is not in the templates or config (only decoded at runtime)
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent
    for f in list((root / "vunscan" / "templates").glob("*.html")) + [root / "config.example.toml"]:
        assert mark not in f.read_text(encoding="utf-8"), str(f)



def test_installer_creates_first_admin_without_a_password_in_config(tmp_path, capsys, monkeypatch):
    cfgfile = tmp_path / "config.toml"
    cfgfile.write_text(f'[app]\nsecret_key = "{SECRET}"\ndata_dir = "{tmp_path.as_posix()}"\n')
    monkeypatch.delenv("VUNSCAN_NEW_PASSWORD", raising=False)
    assert main(["--config", str(cfgfile), "user", "init"]) == 0
    pw = re.search(r"FIRST SIGN-IN: name admin, this password: (\S+)", capsys.readouterr().out).group(1)
    assert pw not in cfgfile.read_text(encoding="utf-8")
    assert main(["--config", str(cfgfile), "user", "init"]) == 0            # second run: nothing changes
    assert "already exist" in capsys.readouterr().out
    with dbm.Database(tmp_path / "vunscan.db").connect() as c:
        assert accounts.authenticate(c, "admin", pw)
    create_app(Config(data_dir=tmp_path, secret_key=SECRET))                # starts with no password in config


def test_operator_does_the_daily_work_but_not_admin_things(site):
    app, database = site
    with database.connect() as c:
        accounts.add(c, "omar", "operator-password", "operator")
        c.execute("INSERT INTO assets (name, vendor, created_at, updated_at) VALUES ('A','x',?,?)", (dbm.now(), dbm.now()))
        aid = c.execute("SELECT id FROM assets").fetchone()[0]
        c.execute("INSERT INTO cves (id, severity, published, last_modified) VALUES ('CVE-1','HIGH','2026-01-01','2026-01-01')")
        c.execute("""INSERT INTO findings (asset_id, cve_id, confidence, status, first_seen, last_seen)
                     VALUES (?, 'CVE-1', 'confirmed', 'new', '2026-01-01', '2026-01-01')""", (aid,))
        fid = c.execute("SELECT id FROM findings").fetchone()[0]
    op = sign_in(app, "omar", "operator-password")
    page = op.get("/").text
    assert 'href="/people"' not in page and "data-open-add" in page          # Add…, but no People
    assert 'data-tab="feed"' not in page                                     # ...and no advisory feeds
    assert op.post("/api/findings/status", json={"ids": [fid], "status": "in_progress", "owner": "Compute"}, headers=O).status_code == 200
    until = (date.today() + timedelta(days=30)).isoformat()
    accept = {"ids": [fid], "status": "risk_accepted", "accepted_until": until, "note": "isolated VLAN"}
    r = op.post("/api/findings/status", json=accept, headers=O)
    assert r.status_code == 403 and "admin" in r.json()["error"]
    for method, path, kw in [("post", "/api/feeds", {"json": {}}), ("post", "/people", {"data": {"name": "x"}}),
                             ("post", f"/assets/{aid}/delete", {}), ("delete", "/api/products/1", {})]:
        assert getattr(op, method)(path, headers=O, follow_redirects=False, **kw).status_code == 403, path
    assert op.get("/people", follow_redirects=False).status_code == 303
    assert op.get("/assets/new").status_code == 200
    # An admin accepts; the operator can still set the owner without becoming the one who accepted it.
    ad = sign_in(app, "admin", "first-admin-pw")
    assert ad.post("/api/findings/status", json=accept, headers=O).status_code == 200
    assert op.post("/api/findings/status", json={**accept, "owner": "Storage"}, headers=O).status_code == 200
    assert op.post("/api/findings/status", json={**accept, "note": "changed"}, headers=O).status_code == 403
    with database.connect() as c:
        f = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    assert (f["status"], f["status_by"], f["owner"], f["accepted_until"]) == ("risk_accepted", "admin", "Storage", until)
    detail = op.get(f"/findings/{fid}").text
    assert 'value="risk_accepted" checked disabled' in detail and "Admins only." in detail


def test_editors_become_admins_on_upgrade(tmp_path):
    database = dbm.Database(tmp_path / "v.db")
    with database.connect() as c:
        accounts.add(c, "old", "old-password-1", "admin")
        c.execute("UPDATE users SET role='editor'")
        c.execute("PRAGMA user_version = 2")
    with dbm.Database(tmp_path / "v.db").connect() as c:
        assert c.execute("SELECT role FROM users").fetchone()[0] == "admin"
