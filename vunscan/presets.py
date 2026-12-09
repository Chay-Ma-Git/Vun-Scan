"""Product presets: map a vendor/model to the NVD CPE identifiers to watch.

`{v}` is replaced by the asset's version, `{u}` by its update/patch level.
CPE names were chosen from NVD's dictionary as of late 2026; use the
"Find CPE" button in the UI to verify or refine them for your estate.
"""
from __future__ import annotations

import re

PRESETS: list[dict] = [
    {
        "key": "cisco-mds", "label": "Cisco MDS 9100/9200/9700 (NX-OS)", "category": "SAN switch",
        "vendor": "Cisco", "match": r"mds|ds-c9\d{3}",
        "identifiers": ["o:cisco:nx-os@{v}", "h:cisco:{hw}"],
        # NVD's hardware names, from the model number. A model not listed here leaves the hardware row out:
        # its findings then show as "Platform unverified" rather than being ruled in or out.
        "hw": {r"9132t": "mds_9132t", r"9148t": "mds_9148t", r"9396t": "mds_9396t", r"9148s": "mds_9148s",
               r"9396s": "mds_9396s", r"9124v": "mds_9124v", r"9148v": "mds_9148v", r"9396v": "mds_9396v",
               r"9220i": "mds_9220i", r"9250i": "mds_9250i", r"9706": "mds_9706", r"9710": "mds_9710",
               r"9718": "mds_9718"},
        "version_hint": "NX-OS version, e.g. 9.4(2a)  (show version)",
        # NVD no longer analyses every CVE (April 2026): these catch MDS CVEs it has not given product data
        "keywords": ["Cisco MDS 9000", "Cisco NX-OS"],
    },
    {
        "key": "cisco-ucs-c", "label": "Cisco UCS C-Series rack server (CIMC)", "category": "Compute",
        "vendor": "Cisco", "match": r"ucsc-c\d{3}|ucs c\d{3}",
        "identifiers": ["a:cisco:integrated_management_controller@{v}"],
        "version_hint": "CIMC firmware, e.g. 4.3(2.240002)",
        "keywords": ["Cisco Integrated Management Controller"],
    },
    {
        "key": "cisco-ucs-fi", "label": "Cisco UCS Fabric Interconnect (UCS Manager)", "category": "Compute",
        "vendor": "Cisco", "match": r"ucs-fi|fabric interconnect|6454|6536",
        "identifiers": ["a:cisco:unified_computing_system@{v}", "a:cisco:ucs_manager@{v}"],
        "version_hint": "UCS Manager / infrastructure bundle, e.g. 4.3(4c)",
        "keywords": ["UCS Fabric Interconnect"],
    },
    {
        "key": "cisco-ucsx-fi", "label": "Cisco UCS X-Series Direct FI (S9108)", "category": "Compute",
        "vendor": "Cisco", "match": r"ucsx-s9108|s9108",
        "identifiers": ["a:cisco:intersight_managed_mode@{v}"],
        "version_hint": "Intersight Managed Mode firmware, e.g. 4.3(5.240191)",
        "keywords": ["UCS X-Series", "Intersight Managed Mode"],
    },
    {
        "key": "dell-powerstore", "label": "Dell PowerStore (PowerStoreOS)", "category": "Storage",
        "vendor": "Dell", "match": r"powerstore",
        "identifiers": ["o:dell:powerstoreos@{v}"],
        "version_hint": "PowerStoreOS, e.g. 4.1.0.0",
        "keywords": ["PowerStore"],
    },
    {
        "key": "dell-unity", "label": "Dell Unity / UnityVSA", "category": "Storage",
        "vendor": "Dell", "match": r"unity",
        "identifiers": ["o:dell:unity_operating_environment@{v}", "o:emc:unity_operating_environment@{v}"],
        "version_hint": "Unity OE, e.g. 5.4.0.0.5.094",
        "keywords": ["Dell Unity"],
    },
    {
        "key": "dell-vnx", "label": "Dell EMC VNX / CLARiiON (end of life)", "category": "Storage",
        "vendor": "Dell", "match": r"vnx|cx4|clariion",
        "identifiers": [],
        "version_hint": "VNX OE / FLARE version",
        "keywords": ["EMC VNX", "CLARiiON"],
    },
    {
        "key": "hpe-ilo4", "label": "HPE ProLiant Gen9 (iLO 4)", "category": "Compute",
        "vendor": "HPE", "match": r"gen9",
        "identifiers": ["o:hp:integrated_lights-out_4_firmware@{v}", "h:hp:integrated_lights-out_4"],
        "version_hint": "iLO 4 firmware, e.g. 2.82",
        "keywords": ["ProLiant Gen9"],
    },
    {
        "key": "hpe-ilo5", "label": "HPE ProLiant Gen10 (iLO 5)", "category": "Compute",
        "vendor": "HPE", "match": r"gen10",
        "identifiers": ["o:hp:integrated_lights-out_5_firmware@{v}", "h:hp:integrated_lights-out_5"],
        "version_hint": "iLO 5 firmware, e.g. 3.08",
        "keywords": ["ProLiant Gen10"],
    },
    {
        "key": "vmware-esxi", "label": "VMware ESXi", "category": "Virtualization",
        "vendor": "VMware", "match": r"esxi?\b",
        "identifiers": ["o:vmware:esxi@{v}#{u}"],
        "version_hint": "Major.minor = 8.0, update = update3e  (build number goes in Build)",
        "keywords": ["VMware ESXi"],
    },
    {
        "key": "vmware-vcenter", "label": "VMware vCenter Server", "category": "Virtualization",
        "vendor": "VMware", "match": r"vcenter|vcsa",
        "identifiers": ["a:vmware:vcenter_server@{v}#{u}"],
        "version_hint": "Major.minor = 8.0, update = update3e",
        "keywords": ["VMware vCenter Server"],
    },
    {
        "key": "vmware-vcf", "label": "VMware Cloud Foundation (VCF)", "category": "Virtualization",
        "vendor": "VMware", "match": r"\bvcf\b|cloud foundation",
        "identifiers": ["a:vmware:cloud_foundation@{v}"],
        "version_hint": "VCF release, e.g. 5.2.1",
        "keywords": ["VMware Cloud Foundation"],
    },
    {
        "key": "win2019", "label": "Windows / Hyper-V Server 2019", "category": "Virtualization",
        "vendor": "Microsoft", "match": r"^(?!.*\b(sql|exchange|sharepoint|office|visual studio|biztalk|dynamics)\b).*(windows|hyper-v).*(2019|17763)|17763",
        "identifiers": ["o:microsoft:windows_server_2019@{v}"],
        "version_hint": "Full build incl. revision, e.g. 10.0.17763.6893  (run: winver)",
        "keywords": [],
    },
    {
        "key": "win2016", "label": "Windows / Hyper-V Server 2016", "category": "Virtualization",
        "vendor": "Microsoft", "match": r"^(?!.*\b(sql|exchange|sharepoint|office|visual studio|biztalk|dynamics)\b).*(windows|hyper-v).*(2016|14393)|14393",
        "identifiers": ["o:microsoft:windows_server_2016@{v}"],
        "version_hint": "Full build incl. revision, e.g. 10.0.14393.7785",
        "keywords": [],
    },
    {
        "key": "nasuni", "label": "Nasuni Edge Appliance / Filer (NVM)", "category": "Storage",
        "vendor": "Nasuni", "match": r"nasuni|nvm filer",
        "identifiers": [],
        "version_hint": "Nasuni Filer version, e.g. 10.1",
        "keywords": ["Nasuni"],
    },
    {
        "key": "avamar", "label": "Dell Avamar", "category": "Backup",
        "vendor": "Dell", "match": r"avamar",
        "identifiers": ["a:dell:avamar_server@{v}"],
        "version_hint": "Avamar server, e.g. 19.10",
        "keywords": ["Avamar"],
    },
]

BY_KEY = {p["key"]: p for p in PRESETS}


def guess(vendor: str, model: str) -> dict | None:
    text = f"{vendor} {model}".lower()
    for p in PRESETS:
        if re.search(p["match"], text):
            return p
    return None


def expand(preset: dict, model: str, version: str, update: str) -> list[str]:
    out = []
    hw = ""
    for pat, name in preset.get("hw", {}).items():
        if re.search(pat, model.lower()):
            hw = name
            break
    for tpl in preset["identifiers"]:
        if "{hw}" in tpl:
            if not hw:
                continue
            tpl = tpl.replace("{hw}", hw)
        s = tpl.replace("{v}", version.strip())
        s = s.replace("#{u}", f"#{update.strip()}" if update.strip() else "")
        s = s.rstrip("@")
        out.append(s)
    return out
