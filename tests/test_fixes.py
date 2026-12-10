"""What to do about a finding: fix released, no fixed version yet, or check (vunscan/fixes.py)."""
import json

from vunscan import fixes


def row(**kw):
    base = {"fixed_in": "", "confidence": "confirmed", "matched": "", "description": "", "configurations": "[]",
            "asset_id": 1, "asset": "A", "quantity": 1, "version": "1.0", "severity": "HIGH", "kev": 0}
    base.update(kw)
    return base


def cfg(**m):
    return json.dumps([{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:ui:x:*:*:*:*:*:*:*:*", **m}]}]}])


def test_released_fix_names_the_version():
    s = fixes.state(row(fixed_in="10.4.57"), "10.3.1")
    assert s["code"] == "released" and s["target"] == "10.4.57" and "10.4.57" in s["detail"]


def test_inclusive_upper_bound_means_no_fixed_version_named():
    s = fixes.state(row(matched="cpe:2.3:a:ui:x:*:*:*:*:*:*:*:*", configurations=cfg(versionEndIncluding="7.3.83")), "7.3.0")
    assert s["code"] == "no_fix" and "7.3.83" in s["detail"]


def test_vendor_text_says_newer_version_is_not_affected():
    d = "A Cross-Site Scripting (XSS) vulnerability found in UniFi Network (Version 7.3.83 and earlier) allows ..."
    assert fixes.state(row(description=d, confidence="keyword"), "10.6.109")["code"] == "newer"
    assert fixes.state(row(description=d, confidence="keyword"), "7.3.0")["code"] != "newer"


def test_vendor_text_fix_version():
    d = "are versions 7.5.176. and earlier ... Mitigation: Update UniFi Network to Version 7.5.187 or later."
    s = fixes.state(row(description=d, confidence="keyword"), "7.5.100")
    assert s["code"] == "text_fix" and s["target"] == "7.5.187"
    assert fixes.state(row(description=d, confidence="keyword"), "7.5.200")["code"] == "already"


def test_nothing_known_says_check_the_advisory():
    s = fixes.state(row(description="A malicious actor with access to the network could exploit ...", confidence="keyword"), "6.0.17")
    assert s["code"] == "unknown"


def test_plan_targets_the_highest_needed_fix_and_counts_the_rest():
    rows = [row(fixed_in="1.2"), row(fixed_in="1.5"), row(description="nothing here", confidence="keyword"),
            row(asset_id=2, asset="B", fixed_in="3.0", kev=1)]
    p = fixes.plan(rows)
    assert p[0]["asset"] == "B"                      # exploited first
    a = next(x for x in p if x["asset"] == "A")
    assert a["target"] == "1.5" and a["fixed_by_target"] == 2 and a["check"] == 1 and a["open"] == 3


def test_releases_listed_one_by_one_do_not_claim_no_fix_exists():
    crit = "cpe:2.3:o:vmware:esxi:8.0:update3e:*:*:*:*:*:*"
    conf = json.dumps([{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": crit}]}]}])
    s = fixes.state(row(matched=crit, configurations=conf), "8.0")
    assert s["code"] == "listed" and "No fixed version" not in s["label"]
