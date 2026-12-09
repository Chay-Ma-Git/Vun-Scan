"""Generate synthetic NVD-shaped records for tests and the demo. All IDs are CVE-2099-*
and every description starts with [DEMO] - these are NOT real vulnerabilities."""
import json
from pathlib import Path

OUT = Path(__file__).parent / "fixtures"


def m(criteria, vulnerable=True, **rng):
    d = {"vulnerable": vulnerable, "criteria": criteria, "matchCriteriaId": "00000000-0000-0000-0000-000000000000"}
    d.update(rng)
    return d


def cve(n, desc, score, sev, configs, status="Analyzed", refs=()):
    return {"cve": {
        "id": f"CVE-2099-{n:04d}", "published": "2099-01-0%dT10:00:00.000" % (n % 9 + 1), "lastModified": "2099-02-01T10:00:00.000",
        "vulnStatus": status, "descriptions": [{"lang": "en", "value": "[DEMO] " + desc}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": sev,
                     "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]} if score else {},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
        "configurations": configs,
        "references": [{"url": u, "tags": ["Vendor Advisory"]} for u in refs],
    }}


NXOS = "cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*"
recs = [
    cve(1001, "Command injection in the NX-OS CLI of MDS 9000 switches lets a local admin run root commands.", 6.7, "MEDIUM",
        [{"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [m(NXOS, versionStartIncluding="9.3", versionEndExcluding="9.4(3)")]},
            {"operator": "OR", "cpeMatch": [m("cpe:2.3:h:cisco:mds_9132t:-:*:*:*:*:*:*:*", False), m("cpe:2.3:h:cisco:mds_9148t:-:*:*:*:*:*:*:*", False)]}]}],
        refs=["https://sec.cloudapps.cisco.com/security/center/demo-advisory-1"]),
    cve(1002, "Nexus 9000 ACI-mode only flaw - must NOT match an MDS switch.", 8.6, "HIGH",
        [{"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [m(NXOS, versionEndExcluding="10.2(5)")]},
            {"operator": "OR", "cpeMatch": [m("cpe:2.3:h:cisco:nexus_93180yc-ex:-:*:*:*:*:*:*:*", False)]}]}]),
    cve(1003, "SNMP denial of service affecting NX-OS releases before 9.4(1).", 7.5, "HIGH",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m(NXOS, versionEndExcluding="9.4(1)")]}]}]),
    cve(1101, "Cisco IMC web UI allows an authenticated attacker to execute OS commands as root.", 9.9, "CRITICAL",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:a:cisco:integrated_management_controller:*:*:*:*:*:*:*:*",
                                                       versionStartIncluding="4.2", versionEndExcluding="4.3(5.250001)")]}]}]),
    cve(1201, "PowerStoreOS management interface authentication bypass.", 9.8, "CRITICAL",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionEndExcluding="4.1.0.0")]}]}],
        refs=["https://www.dell.com/support/kbdoc/demo"]),
    cve(1202, "PowerStoreOS 3.x only - fixed in 3.6.1.", 5.3, "MEDIUM",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:o:dell:powerstoreos:*:*:*:*:*:*:*:*", versionStartIncluding="3.0", versionEndExcluding="3.6.1")]}]}]),
    cve(1301, "ESXi heap overflow in the VMX process (listed per update, NVD style).", 9.3, "CRITICAL",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:o:vmware:esxi:8.0:update3:*:*:*:*:*:*"),
                                                     m("cpe:2.3:o:vmware:esxi:8.0:update3b:*:*:*:*:*:*"),
                                                     m("cpe:2.3:o:vmware:esxi:8.0:update3e:*:*:*:*:*:*")]}]}]),
    cve(1302, "ESXi 7.0 only - must not match 8.0.", 7.1, "HIGH",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:o:vmware:esxi:7.0:update3:*:*:*:*:*:*")]}]}]),
    cve(1401, "vCenter Server DCERPC heap overflow.", 9.8, "CRITICAL",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:a:vmware:vcenter_server:8.0:update2:*:*:*:*:*:*"),
                                                     m("cpe:2.3:a:vmware:vcenter_server:8.0:update3:*:*:*:*:*:*"),
                                                     m("cpe:2.3:a:vmware:vcenter_server:8.0:update3d:*:*:*:*:*:*")]}]}]),
    cve(1402, "Cloud Foundation bundles an affected vCenter.", 9.8, "CRITICAL",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:a:vmware:cloud_foundation:*:*:*:*:*:*:*:*", versionStartIncluding="5.0", versionEndExcluding="5.2.1.1")]}]}]),
    cve(1501, "Windows Hyper-V remote code execution.", 8.8, "HIGH",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:x64:*", versionEndExcluding="10.0.17763.7009")]}]}]),
    cve(1502, "Windows kernel elevation of privilege.", 7.8, "HIGH",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*", versionEndExcluding="10.0.14393.7973")]}]}]),
    cve(1601, "HPE iLO 4 unauthenticated remote code execution.", 9.8, "CRITICAL",
        [{"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [m("cpe:2.3:o:hp:integrated_lights-out_4_firmware:*:*:*:*:*:*:*:*", versionEndExcluding="2.83")]},
            {"operator": "OR", "cpeMatch": [m("cpe:2.3:h:hp:integrated_lights-out_4:-:*:*:*:*:*:*:*", False)]}]}]),
    cve(1701, "Nasuni Edge Appliance allows path traversal in the web UI. (not yet analysed by NVD)", 8.1, "HIGH", [], status="Awaiting Analysis"),
    cve(1801, "UCS Manager / Fabric Interconnect SSH denial of service.", 5.3, "MEDIUM",
        [{"nodes": [{"operator": "OR", "cpeMatch": [m("cpe:2.3:a:cisco:ucs_manager:*:*:*:*:*:*:*:*", versionEndExcluding="4.3(4a)")]}]}]),
]
(OUT / "nvd").mkdir(parents=True, exist_ok=True)
(OUT / "nvd" / "demo.json").write_text(json.dumps({"vulnerabilities": recs}, indent=1))
(OUT / "kev.json").write_text(json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2099-1001", "dateAdded": "2099-01-10", "dueDate": "2099-01-31", "knownRansomwareCampaignUse": "Unknown",
     "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product."},
    {"cveID": "CVE-2099-1301", "dateAdded": "2099-01-12", "dueDate": "2099-02-02", "knownRansomwareCampaignUse": "Known",
     "requiredAction": "Apply mitigations per vendor instructions."}]}, indent=1))
(OUT / "epss.json").write_text(json.dumps({"CVE-2099-1001": [0.42, 0.97], "CVE-2099-1101": [0.12, 0.93], "CVE-2099-1201": [0.31, 0.96],
                                            "CVE-2099-1301": [0.55, 0.98], "CVE-2099-1401": [0.68, 0.99], "CVE-2099-1501": [0.03, 0.71]}))
print("fixtures written")
