"""lr3 review repros."""
import json
import threading
import time
from pathlib import Path

import pytest

from vunscan import cpe, versions, db as dbm, notifier
from vunscan.scanner import Scanner
from tests.test_prehunt import Env, cve, one, m, node

HERE = Path(__file__).parent


@pytest.fixture
def e(tmp_path):
    return Env(tmp_path)


def test_panos_hotfix_version_real_nvd_record(e):
    rec = json.loads((HERE / "fixtures" / "cve-2024-3400.json").read_text())["vulnerabilities"][0]["cve"]
    e.set_cves([rec])
    # the preset's own hint: "PAN-OS version, e.g. 11.1.2-h3"
    e.add("fw-hotfix", ["o:paloaltonetworks:pan-os"], "11.1.2-h1")
    e.add("fw-base", ["o:paloaltonetworks:pan-os"], "11.1.2")
    e.scan()
    got = {r["name"] for r in e.q("SELECT a.name FROM findings f JOIN assets a ON a.id=f.asset_id WHERE cve_id='CVE-2024-3400'")}
    print("assets flagged for CVE-2024-3400:", got)
    assert got == {"fw-hotfix", "fw-base"}


def test_qnap_build_typed_in_version_is_missed():
    # NVD's usual QNAP form (2546 of 3200 QTS criteria): version + update "build_YYYYMMDD"
    cfg = [{"nodes": [node(m("cpe:2.3:o:qnap:qts:5.1.3.2578:build_20231110:*:*:*:*:*:*"))]}]
    for v in ("5.1.3.2578", "5.1.3.2578 build 20231110"):
        r = cpe.evaluate(cfg, [cpe.Identity("o", "qnap", "qts", v)])
        print(repr(v), r.matched, r.confidence)


def test_kev_flood_after_kev_was_unavailable_on_an_earlier_scan(e, monkeypatch):
    e.add("mds", ["o:cisco:nx-os"], "9.4(2)")
    e.set_cves([cve(f"CVE-2099-00{i:02d}", one("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)"))
                for i in range(5)])
    e.set_kev([f"CVE-2099-00{i:02d}" for i in range(5)], added="2021-11-03")   # listed by CISA years ago
    s = Scanner(e.cfg, e.db)
    monkeypatch.setattr(s.feeds, "kev", lambda: (_ for _ in ()).throw(ConnectionError("cisa.gov timed out")))
    r1 = s.run(notify=False)
    print("scan 1:", r1["status"], r1["warnings"])
    r2 = e.scan()
    print("scan 2 kev_new:", r2["kev_new"])
    assert r2["kev_new"] == []


def test_v6_migration_unpins_teams_own_second_version(e):
    aid = e.add("mds-pair", ["o:cisco:nx-os@9.3(5)", "o:cisco:nx-os", "h:cisco:mds_9132t"], "9.4(2)")
    e.x("UPDATE assets SET preset='cisco-mds', model='MDS 9132T' WHERE id=?", aid)
    e.x("PRAGMA user_version = 5")
    dbm.Database(e.cfg.db_path)
    after = json.loads(e.q("SELECT identifiers FROM assets")[0]["identifiers"])
    print("identifiers after v6:", after)
    assert "o:cisco:nx-os@9.3(5)" in after


def test_failed_scan_after_some_assets_committed(e, monkeypatch):
    e.cfg.smtp_host, e.cfg.mail_to = "relay", ["t@x"]
    from tests.test_prehunt import FakeSMTP, body
    import smtplib
    FakeSMTP.sent = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    e.add("a1", ["o:cisco:nx-os"], "9.4(2)")
    e.add("a2", ["o:dell:powerstoreos"], "3.6.0.0")
    e.set_cves([cve("CVE-2099-0201", one("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)")),
                cve("CVE-2099-0202", one("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.0"))])
    real = cpe.evaluate
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("database is locked")   # e.g. the second asset's BEGIN IMMEDIATE timing out
        return real(*a, **k)
    monkeypatch.setattr(cpe, "evaluate", flaky)
    r = Scanner(e.cfg, e.db).run()
    print("status:", r["status"], "| findings now in DB:", [(x["cve_id"], x["status"]) for x in e.q("SELECT * FROM findings")])
    txt = body(FakeSMTP.sent[-1]); html = body(FakeSMTP.sent[-1], "html")
    print("email text:", [l for l in txt.splitlines() if "NOT" in l])
    assert e.q("SELECT * FROM findings")                      # the first group was written...
    assert "NOT updated" not in txt and "No findings were opened" not in html   # ...so the email must not deny it
    assert "1 asset group(s) were already updated" in txt and "1 asset group was already updated" in html


def test_digest_sent_but_db_locked_marks_email_failed_and_resends(e, monkeypatch):
    e.cfg.smtp_host, e.cfg.mail_to = "relay", ["t@x"]
    from tests.test_prehunt import FakeSMTP
    import smtplib, sqlite3
    FakeSMTP.sent = []
    e.add("ps", ["o:dell:powerstoreos"], "3.6.0.0")
    e.set_cves([cve("CVE-2099-0301", one("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.0"))])

    class SlowLockingSMTP(FakeSMTP):
        def send_message(self, msg):
            # while the relay takes the message, the web task starts a long write (e.g. a big import)
            def hold():
                c = sqlite3.connect(e.cfg.db_path, timeout=30)
                c.execute("BEGIN IMMEDIATE")
                time.sleep(32)
                c.rollback()
                c.close()
            threading.Thread(target=hold, daemon=True).start()
            time.sleep(0.5)
            return super().send_message(msg)
    monkeypatch.setattr(smtplib, "SMTP", SlowLockingSMTP)
    r = Scanner(e.cfg, e.db).run()
    print("scan 1:", r["status"], "| emails so far:", len(FakeSMTP.sent))
    print("log:", [l for l in e.q("SELECT log FROM scans")[0]["log"].splitlines() if "mail" in l.lower()])
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    r2 = Scanner(e.cfg, e.db).run()
    print("scan 2 emails total:", len(FakeSMTP.sent), [m["Subject"] for m in FakeSMTP.sent])
    assert len(FakeSMTP.sent) == 1


def test_nvd_record_corrected_history_text(e):
    e.add("mds", ["o:cisco:nx-os"], "9.4(2)")
    e.set_cves([cve("CVE-2099-0001", one("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)"))])
    e.scan()
    e.x("UPDATE findings SET status='mitigated', status_by='alice'")
    e.set_cves([cve("CVE-2099-0001", one("cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*", versionEndExcluding="17.9"),
                    lm="2099-03-01T00:00:00.000")])
    e.x("UPDATE cves SET fetched_at='2000-01-01'")
    e.scan()
    h = e.q("SELECT note FROM history WHERE action='Resolved automatically'")
    print("history note:", h[0]["note"])
    assert "version" not in h[0]["note"]


def test_switched_off_group_upgraded_then_back_on_restores_old_versions_decision(e):
    aid = e.add("mds", ["o:cisco:nx-os"], "9.3(5)")
    e.add("other", ["o:dell:powerstoreos"], "4.1.0.0")   # an active group, so the scan has something to scan
    e.set_cves([cve("CVE-2099-0401", one("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)"))])
    e.scan()
    e.x("UPDATE findings SET status='risk_accepted', status_by='alice', accepted_until='2099-01-01', "
        "status_note='9.3(5) only, mgmt VLAN'")
    e.x("UPDATE assets SET active=0 WHERE id=?", aid)
    e.scan()
    e.x("UPDATE assets SET active=1, version='9.4(1)' WHERE id=?", aid)   # back in service on new firmware
    e.scan()
    f = e.q("SELECT status, status_note FROM findings WHERE cve_id='CVE-2099-0401'")[0]
    print("after re-activation on 9.4(1):", f)
    assert f["status"] == "new"


def test_kev_listing_of_old_mitigated_finding_is_called_new(e, monkeypatch):
    from tests.test_prehunt import FakeSMTP, body
    import smtplib
    from datetime import date
    e.cfg.smtp_host, e.cfg.mail_to = "relay", ["t@x"]
    FakeSMTP.sent = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    e.add("mds", ["o:cisco:nx-os"], "9.4(2)")
    e.set_cves([cve("CVE-2099-0501", one("cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*", versionEndExcluding="9.4(3)"))])
    Scanner(e.cfg, e.db).run()
    e.x("UPDATE findings SET status='mitigated', status_by='alice'")
    e.set_kev(["CVE-2099-0501"], added=date.today().isoformat())
    Scanner(e.cfg, e.db).run()
    print("emails:", [m_["Subject"] for m_ in FakeSMTP.sent])
    assert "new vulnerabilit" not in FakeSMTP.sent[-1]["Subject"]
