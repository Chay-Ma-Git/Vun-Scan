from vunscan import versions
from vunscan.cpe import CONFIRMED, PLATFORM_UNVERIFIED, VERSION_UNKNOWN, Identity, evaluate


def test_version_compare():
    assert versions.compare("9.4(2a)", "9.4(2)") > 0
    assert versions.compare("9.3(5)", "9.4(1)") < 0
    assert versions.compare("4.3(2.240002)", "4.3(5.250001)") < 0
    assert versions.compare("10.0.17763.6893", "10.0.17763.7009") < 0
    assert versions.compare("1.0", "1.0.0") == 0
    assert versions.compare("2.0rc1", "2.0") < 0
    assert versions.equal("9.3\\(5\\)", "9.3(5)")
    assert versions.in_range("9.4(2)", start_incl="9.3", end_excl="9.4(3)")
    assert not versions.in_range("9.4(3)", start_incl="9.3", end_excl="9.4(3)")


def test_identity_parse():
    i = Identity.parse("o:vmware:esxi@8.0#update3e")
    assert (i.part, i.vendor, i.product, i.version, i.update) == ("o", "vmware", "esxi", "8.0", "update3e")
    j = Identity.parse("cpe:2.3:o:cisco:nx-os:9.3\\(5\\):*:*:*:*:*:*:*")
    assert j.version == "9.3(5)"


NX = "cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*"
PLATFORM_CFG = [{"operator": "AND", "nodes": [
    {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": NX, "versionEndExcluding": "9.4(3)"}]},
    {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:h:cisco:mds_9132t:-:*:*:*:*:*:*:*"}]}]}]


def test_platform_and_config():
    mds = [Identity("o", "cisco", "nx-os", "9.4(2)"), Identity("h", "cisco", "mds_9132t")]
    nexus = [Identity("o", "cisco", "nx-os", "9.4(2)"), Identity("h", "cisco", "nexus_9300")]
    sw_only = [Identity("o", "cisco", "nx-os", "9.4(2)")]
    assert evaluate(PLATFORM_CFG, mds).confidence == CONFIRMED
    assert not evaluate(PLATFORM_CFG, nexus).matched          # hardware known and not listed
    assert evaluate(PLATFORM_CFG, sw_only).confidence == PLATFORM_UNVERIFIED
    patched = [Identity("o", "cisco", "nx-os", "9.4(3)"), Identity("h", "cisco", "mds_9132t")]
    assert not evaluate(PLATFORM_CFG, patched).matched


def test_vmware_update_enumeration():
    cfg = [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:vmware:esxi:8.0:update3:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:vmware:esxi:8.0:update3e:*:*:*:*:*:*"}]}]}]
    assert evaluate(cfg, [Identity("o", "vmware", "esxi", "8.0", "update_3e")]).confidence == CONFIRMED
    assert not evaluate(cfg, [Identity("o", "vmware", "esxi", "8.0", "update3f")]).matched
    assert not evaluate(cfg, [Identity("o", "vmware", "esxi", "7.0", "update3")]).matched
    assert evaluate(cfg, [Identity("o", "vmware", "esxi", "8.0")]).confidence == VERSION_UNKNOWN


def test_unknown_version_is_flagged_not_dropped():
    cfg = [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": NX, "versionEndExcluding": "9.4(1)"}]}]}]
    assert evaluate(cfg, [Identity("o", "cisco", "nx-os", "")]).confidence == VERSION_UNKNOWN
