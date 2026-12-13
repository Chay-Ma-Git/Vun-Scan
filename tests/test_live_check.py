"""From a live scan compared with NVD (2026-12-13): real records where reading the data too literally either
hid a vulnerability or overstated one."""
import json
from pathlib import Path

from vunscan import cpe

REC = json.loads((Path(__file__).parent / "fixtures" / "live-check-records.json").read_text())


def ids(*texts):
    return [cpe.Identity.parse(t) for t in texts]


def test_hotfix_inside_a_range_marked_no_hotfix_is_not_ruled_out():
    # PAN-OS 11.1.0 up to 11.1.16, hotfix "-": 11.1.2-h1 is neither confirmed nor ruled out
    r = cpe.evaluate(REC["CVE-2026-0301"], ids("o:paloaltonetworks:pan-os@11.1.2#h1"))
    assert r.matched and r.confidence == "version_unknown"
    assert cpe.evaluate(REC["CVE-2026-0301"], ids("o:paloaltonetworks:pan-os@11.1.2")).confidence == "confirmed"
    assert not cpe.evaluate(REC["CVE-2026-0301"], ids("o:paloaltonetworks:pan-os@11.2.0#h1")).matched


def test_a_product_listed_with_no_version_is_not_confirmed():
    r = cpe.evaluate(REC["CVE-2020-12695"], ids("a:ui:unifi_controller@10.6.109"))
    assert r.matched and r.confidence == "version_unknown"


def test_updates_listed_one_by_one_still_rule_out_a_later_update():
    # vCenter 8.0 Update 2 is not among the listed updates (fixed there, per VMware's advisory)
    assert not cpe.evaluate(REC["CVE-2023-34048"], ids("a:vmware:vcenter_server@8.0#update2")).matched
    assert cpe.evaluate(REC["CVE-2023-34048"], ids("a:vmware:vcenter_server@8.0#update1c")).matched
