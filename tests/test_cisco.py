"""Cisco openVuln: offline, against a fake Cisco server."""
import json

import httpx

from vunscan import cpe
from vunscan.scanner import Scanner
from vunscan.sources import cisco

from test_feeds import setup


def fake_cisco(answers, calls):
    """answers: OSType path -> (status, json body). Records every request in calls."""
    def handler(req: httpx.Request):
        calls.append(req)
        if req.url.host == "id.cisco.com":
            status, body = answers.get("token", (200, {"access_token": "t0k", "expires_in": 3599}))
            return httpx.Response(status, json=body)
        status, body = answers[req.url.path.rsplit("/", 1)[-1]]
        return httpx.Response(status, json=body)
    return httpx.Client(transport=httpx.MockTransport(handler))


ADVISORY = {"advisories": [{
    "advisoryId": "cisco-sa-demo-nxos", "advisoryTitle": "Cisco NX-OS demo flaw",
    "cves": "CVE-2099-7001", "cvssBaseScore": "8.6", "sir": "High", "firstFixed": ["9.4(3)"],
    "publicationUrl": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-demo-nxos",
    "firstPublished": "2099-01-01T00:00:00", "lastUpdated": "2099-01-02T00:00:00"}]}


def cisco_scanner(tmp_path, monkeypatch, answers, calls):
    monkeypatch.setattr(cisco, "GAP", 0)
    cfg, database = setup(tmp_path)
    cfg.cisco_client_id, cfg.cisco_client_secret = "id", "secret"
    s = Scanner(cfg, database)
    s.cisco = cisco.OpenVuln(cfg, log=s.log, client=fake_cisco(answers, calls))
    return s, database


def test_which_assets_cisco_can_check():
    ids = lambda *t: [cpe.Identity.parse(x) for x in t]
    assert cisco.queries(ids("o:cisco:nx-os@9.4(2a)", "h:cisco:mds_9132t")) == [("nxos", "9.4(2a)", "MDS9000")]
    assert cisco.queries(ids("o:cisco:ios_xe@17.9.4", "h:cisco:mds_9132t")) == [("iosxe", "17.9.4", "")]
    assert cisco.queries(ids("o:cisco:nx-os")) == []                       # no version: nothing to ask
    assert cisco.queries(ids("a:cisco:ucs_manager@4.3(4c)")) == []         # not an openVuln OSType


def test_parse_tolerates_cisco_shapes():
    assert cisco.parse({"errorCode": "NO_IOS_AFFECTING_ADVISORIES_FOUND"}) == []
    a = cisco.parse(ADVISORY)[0]
    assert a["cves"] == ["CVE-2099-7001"] and a["score"] == 8.6 and a["severity"] == "HIGH"
    b = cisco.parse({"advisories": [{"cves": ["NA", "CVE-2099-1", "cve-2099-7002"], "cvssBaseScore": "NA"}]})[0]
    assert b["cves"] == ["CVE-2099-7002"] and b["score"] is None


def test_cisco_confirms_and_adds_findings(tmp_path, monkeypatch):
    calls = []
    s, database = cisco_scanner(tmp_path, monkeypatch, {"nxos": (200, ADVISORY)}, calls)
    res = s.run(notify=False)
    assert res["status"] == "ok" and not res["warnings"], res
    api = [r for r in calls if r.url.host == "apix.cisco.com"]
    assert len(api) == 1                                                    # one call per OS/version/platform
    assert api[0].url.params["version"] == "9.4(2)" and api[0].url.params["platformAlias"] == "MDS9000"
    assert api[0].headers["authorization"] == "Bearer t0k"
    with database.connect() as c:
        f = c.execute("""SELECT f.*, c.vuln_status, c.severity FROM findings f JOIN cves c ON c.id=f.cve_id
                         WHERE f.cve_id='CVE-2099-7001'""").fetchone()
    assert f and f["confidence"] == "confirmed" and f["fixed_in"] == "9.4(3)"
    assert "Cisco advisory cisco-sa-demo-nxos" in f["matched"]
    assert f["vuln_status"] == "Cisco" and f["severity"] == "HIGH"


def test_cisco_outage_is_a_warning_and_closes_nothing(tmp_path, monkeypatch):
    calls = []
    answers = {"nxos": (200, ADVISORY)}
    s, database = cisco_scanner(tmp_path, monkeypatch, answers, calls)
    assert s.run(notify=False)["status"] == "ok"
    answers["nxos"] = (500, {})
    s2 = Scanner(s.cfg, database)
    s2.cisco = cisco.OpenVuln(s.cfg, log=s2.log, client=fake_cisco(answers, calls))
    res = s2.run(notify=False)
    assert res["status"] == "ok" and any("Cisco openVuln" in w for w in res["warnings"])
    with database.connect() as c:
        assert c.execute("SELECT status FROM findings WHERE cve_id='CVE-2099-7001'").fetchone()[0] != "resolved"
    # Cisco answers again: the version is no longer affected -> closed as usual
    answers["nxos"] = (404, {"errorCode": "NO_DATA_FOUND"})
    s3 = Scanner(s.cfg, database)
    s3.cisco = cisco.OpenVuln(s.cfg, log=s3.log, client=fake_cisco(answers, calls))
    assert s3.run(notify=False)["status"] == "ok"
    with database.connect() as c:
        assert c.execute("SELECT status FROM findings WHERE cve_id='CVE-2099-7001'").fetchone()[0] == "resolved"


def test_bad_cisco_credentials_warn_once(tmp_path, monkeypatch):
    calls = []
    s, database = cisco_scanner(tmp_path, monkeypatch, {"token": (401, {"error": "invalid_client"})}, calls)
    with database.connect() as c:   # a second Cisco asset: still only one warning and one token attempt
        c.execute("""INSERT INTO assets (name, vendor, version, identifiers, keywords, created_at, updated_at)
                     VALUES ('n9k','Cisco','10.3(4a)','["o:cisco:nx-os"]','[]','x','x')""")
    res = s.run(notify=False)
    assert res["status"] == "ok"
    assert len([w for w in res["warnings"] if "Cisco" in w]) == 1 and "credentials" in res["warnings"][0]
    assert len(calls) == 1


def test_cisco_is_off_without_credentials(tmp_path):
    cfg, database = setup(tmp_path)
    assert not Scanner(cfg, database).cisco.enabled


def test_nvd_and_cisco_reasons_are_combined(tmp_path, monkeypatch):
    calls = []
    s, database = cisco_scanner(tmp_path, monkeypatch, {"nxos": (404, {})}, calls)
    s.run(notify=False)
    with database.connect() as c:
        nvd = c.execute("SELECT cve_id, matched FROM findings f JOIN assets a ON a.id=f.asset_id WHERE a.name='mds'").fetchone()
    assert nvd, "fixture should give the MDS at least one NVD finding"
    both = {"advisories": [dict(ADVISORY["advisories"][0], cves=[nvd["cve_id"]], firstFixed="9.4(4)")]}
    s2 = Scanner(s.cfg, database)
    s2.cisco = cisco.OpenVuln(s.cfg, log=s2.log, client=fake_cisco({"nxos": (200, both)}, calls))
    s2.run(notify=False)
    with database.connect() as c:
        f = c.execute("SELECT * FROM findings WHERE cve_id=? AND asset_id=(SELECT id FROM assets WHERE name='mds')",
                      (nvd["cve_id"],)).fetchone()
    assert f["matched"].startswith(nvd["matched"]) and "Cisco advisory" in f["matched"]
    assert f["fixed_in"] == "9.4(4)" and f["status"] != "resolved"
