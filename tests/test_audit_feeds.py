"""Reproductions from the independent feeds review: each failed before its fix."""
import json, time, httpx, pytest
from vunscan.config import Config
from vunscan.sources import feeds as F, advisories as adv, cisco
from vunscan import presets

def mkfeeds(tmp_path, handler, monkeypatch):
    monkeypatch.setattr(F.time, "sleep", lambda s: None)
    f = F.Feeds(Config(data_dir=tmp_path), log=print)
    f._client = httpx.Client(transport=httpx.MockTransport(handler))
    return f

@pytest.mark.parametrize("code", [500, 502, 504])
def test_nvd_transient_5xx_is_retried(tmp_path, monkeypatch, code):
    calls = []
    def h(req):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(code, text="Bad gateway")
        return httpx.Response(200, json={"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []})
    f = mkfeeds(tmp_path, h, monkeypatch)
    try:
        f.cves_for_product("cpe:2.3:o:cisco:nx-os", None)
        print(code, "OK after", len(calls), "calls")
    except Exception as e:
        print(code, "RAISED after", len(calls), "call(s):", type(e).__name__, str(e)[:80])
        raise

def test_rss10_rdf_items_are_read():
    xml = b'''<?xml version="1.0"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/">
 <channel rdf:about="https://x/"><title>Vendor PSIRT</title><link>https://x/</link><description>d</description></channel>
 <item rdf:about="https://x/a1"><title>Cisco NX-OS Software DoS CVE-2026-1111</title><link>https://x/a1</link>
  <description>Affects Cisco MDS 9000</description></item>
</rdf:RDF>'''
    items = adv.parse(xml)
    print("RSS1.0 items parsed:", items)
    assert len(items) == 1

def test_atom_xhtml_content_keeps_cves():
    xml = b'''<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>PSIRT</title><id>urn:x</id><updated>2026-01-01T00:00:00Z</updated>
<entry><title>Security update for NX-OS</title><id>urn:a1</id><updated>2026-01-01T00:00:00Z</updated>
<link href="https://x/a1"/>
<summary type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml"><p>Fixes CVE-2026-2222 in Cisco MDS 9000.</p></div></summary>
</entry></feed>'''
    items = adv.parse(xml)
    print("Atom xhtml item:", items)
    assert items[0]["cves"] == ["CVE-2026-2222"]

def test_cisco_mds_9700_gets_platform():
    p = presets.BY_KEY["cisco-mds"]
    from vunscan import cpe
    for model in ["DS-C9706", "DS-C9710", "DS-C9250I-K9", "DS-C9132T-K9"]:
        ids = [cpe.Identity.parse(i) for i in presets.expand(p, model, "9.4(2)", "")]
        print(model, [str(i) for i in ids], "->", cisco.queries(ids))
    ids = [cpe.Identity.parse(i) for i in presets.expand(p, "DS-C9706", "9.4(2)", "")]
    assert cisco.queries(ids)[0][2] == "MDS9000"


def test_kev_single_transient(tmp_path):
    n = []
    def h(req):
        n.append(1)
        if len(n) == 1: raise httpx.ConnectError("connection reset")
        return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-1"}]})
    f = F.Feeds(Config(data_dir=tmp_path)); f._client = httpx.Client(transport=httpx.MockTransport(h))
    try:
        print("kev:", f.kev())
    except Exception as e:
        print("KEV RAISED after", len(n), "call:", type(e).__name__, e); raise
