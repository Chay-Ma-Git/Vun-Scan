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


# --- Missing information must never rule a CVE out -------------------------------------------

def _pf(hw_criteria, end="9.4(3)"):
    return [{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": NX, "versionEndExcluding": end}]},
        {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": c} for c in hw_criteria]}]}]


MDS = [Identity("o", "cisco", "nx-os", "9.4(2)"), Identity("h", "cisco", "mds_9132t")]


def test_long_nvd_hardware_name_still_matches():
    cfg = _pf(["cpe:2.3:h:cisco:mds_9132t_32-gbps_multilayer_fabric_switch:-:*:*:*:*:*:*:*"])
    assert evaluate(cfg, MDS).confidence == CONFIRMED


def test_hardware_name_nvd_never_uses_is_unverified_not_excluded():
    # NVD names the platform by family; our hardware name appears in no candidate CVE.
    cfg = _pf(["cpe:2.3:h:cisco:mds_9000_series_multilayer_switches:-:*:*:*:*:*:*:*"])
    known = {"h:cisco:mds_9000_series_multilayer_switches"}
    assert evaluate(cfg, MDS, known).confidence == PLATFORM_UNVERIFIED


def test_known_hardware_not_listed_is_excluded():
    cfg = _pf(["cpe:2.3:h:cisco:nexus_93180yc-fx:-:*:*:*:*:*:*:*"])
    known = {"h:cisco:nexus_93180yc-fx", "h:cisco:mds_9132t"}
    assert not evaluate(cfg, MDS, known).matched


def test_other_vendor_platform_is_unverified_not_excluded():
    cfg = _pf(["cpe:2.3:h:intel:xeon_gold_6338:-:*:*:*:*:*:*:*"])
    assert evaluate(cfg, MDS, {"h:cisco:mds_9132t"}).confidence == PLATFORM_UNVERIFIED


def test_target_platform_or_edition_cannot_be_confirmed():
    cfg = [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:cisco:integrated_management_controller:*:*:*:*:*:*:ucs_c_m7:*",
         "versionEndExcluding": "4.3(3)"}]}]}]
    ident = [Identity("a", "cisco", "integrated_management_controller", "4.3(2.240002)")]
    assert evaluate(cfg, ident).confidence == PLATFORM_UNVERIFIED


def test_update_field_checked_with_ranges():
    cfg = [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:vmware:esxi:*:update3:*:*:*:*:*:*", "versionStartIncluding": "8.0",
         "versionEndExcluding": "8.1"}]}]}]
    assert evaluate(cfg, [Identity("o", "vmware", "esxi", "8.0", "update3")]).confidence == CONFIRMED
    assert not evaluate(cfg, [Identity("o", "vmware", "esxi", "8.0", "update2")]).matched
    assert evaluate(cfg, [Identity("o", "vmware", "esxi", "8.0")]).confidence == VERSION_UNKNOWN


def test_real_vendor_version_orderings():
    ordered = [
        ["9.3(9)", "9.3(10)", "9.3(14)", "9.4(1)", "9.4(1a)", "9.4(2)", "9.4(2a)", "10.2(1)"],           # Cisco NX-OS
        ["4.2(3e)", "4.3(2.240002)", "4.3(2.240009)", "4.3(3.240043)", "4.3(4a)"],                       # Cisco CIMC / UCSM
        ["7.00.00.172", "7.00.30.00", "7.10.30.00", "7.10.50.10"],                                       # Dell iDRAC
        ["2.78", "2.82", "2.90", "3.04", "3.09"],                                                        # HPE iLO
        ["8.0", "8.0 update1", "8.0 update2c", "8.0 update3", "8.0 update3e"],                           # VMware ESXi
        ["3.5.0.0", "3.6.0.2", "4.0.0.0", "4.1.0.1"],                                                    # Dell PowerStoreOS
        ["10.0.17763.6893", "10.0.17763.7009", "10.0.20348.2700"],                                       # Windows Server
        ["535.183.01", "535.216.01", "550.54.15"],                                                       # NVIDIA driver
        ["10.1.0", "10.1.1", "10.1.10", "10.2.0"],                                                       # Veeam style
    ]
    for seq in ordered:
        for lo, hi in zip(seq, seq[1:]):
            assert versions.compare(lo, hi) < 0, (lo, hi)
            assert versions.compare(hi, lo) > 0, (hi, lo)
