"""Product presets: map a vendor/model to the NVD CPE identifiers to watch.

`{v}` is replaced by the asset's version, `{u}` by its update/patch level.
Every CPE name here appears in NVD's own CVE records (checked against the full NVD data, December 2026);
products NVD has no name for are watched by keyword. Use the "Find CPE" button in the UI to refine them.
"""
from __future__ import annotations

import re

# Windows presets skip products that merely run on Windows
NOT_SQL = r"^(?!.*\b(sql|exchange|sharepoint|office|visual studio|biztalk|dynamics)\b)"
PRESETS: list[dict] = [
    # ---- Compute - Rack Servers ------------------------------------------------------------------
    {
        "key": "cisco-ucs-c", "label": "Cisco UCS C-Series rack server (CIMC)", "category": "Compute - Rack Servers",
        "vendor": "Cisco", "match": r"ucsc-c\d{3}|ucs c\d{3}",
        "identifiers": ["a:cisco:integrated_management_controller@{v}"],
        "version_hint": "CIMC firmware, e.g. 4.3(2.240002)",
        # NVD has given recent CIMC CVEs no product data at all: the keyword is what catches them
        "keywords": ["Cisco Integrated Management Controller"],
    },
    {
        "key": "dell-idrac10", "label": "Dell PowerEdge 17G (iDRAC10)", "category": "Compute - Rack Servers",
        "vendor": "Dell", "match": r"idrac\s*10|poweredge\s*[a-z]{1,3}\d7\d",
        "identifiers": ["o:dell:idrac10_firmware@{v}"],
        "version_hint": "iDRAC10 firmware, e.g. 1.20.25.00",
        "keywords": ["iDRAC10"],
    },
    {
        "key": "dell-idrac9", "label": "Dell PowerEdge 14G-16G (iDRAC9)", "category": "Compute - Rack Servers",
        "vendor": "Dell", "match": r"idrac\s*9|poweredge\s*[a-z]{1,3}\d[4-6]\d",
        "identifiers": ["o:dell:idrac9_firmware@{v}", "o:dell:emc_idrac9_firmware@{v}"],
        "version_hint": "iDRAC9 firmware, e.g. 7.00.00.181",
        "keywords": ["iDRAC9"],
    },
    {
        "key": "dell-idrac8", "label": "Dell PowerEdge 13G (iDRAC8, end of life)", "category": "Compute - Rack Servers",
        "vendor": "Dell", "match": r"idrac\s*8|poweredge\s*[a-z]{1,3}\d3\d",
        "identifiers": ["o:dell:idrac8_firmware@{v}", "o:dell:emc_idrac8_firmware@{v}"],
        "version_hint": "iDRAC8 firmware, e.g. 2.85.85.85",
        "keywords": ["iDRAC8"],
    },
    {
        "key": "hpe-ilo4", "label": "HPE ProLiant Gen9 (iLO 4)", "category": "Compute - Rack Servers",
        "vendor": "HPE", "match": r"gen\s?9\b|ilo\s?4\b",
        "identifiers": ["o:hp:integrated_lights-out_4_firmware@{v}", "o:hp:integrated_lights-out_4@{v}",
                        "h:hp:integrated_lights-out_4"],
        "version_hint": "iLO 4 firmware, e.g. 2.82",
        "keywords": ["Integrated Lights-Out 4"],
    },
    {
        # NVD files iLO 5 under both hp and hpe (hpe since 2021)
        "key": "hpe-ilo5", "label": "HPE ProLiant Gen10 (iLO 5)", "category": "Compute - Rack Servers",
        "vendor": "HPE", "match": r"gen\s?10\b|ilo\s?5\b",
        "identifiers": ["o:hpe:integrated_lights-out_5_firmware@{v}", "o:hp:integrated_lights-out_5_firmware@{v}",
                        "o:hp:integrated_lights-out_5@{v}"],
        "version_hint": "iLO 5 firmware, e.g. 3.08",
        "keywords": ["Integrated Lights-Out 5"],
    },
    {
        "key": "hpe-ilo6", "label": "HPE ProLiant Gen11 (iLO 6)", "category": "Compute - Rack Servers",
        "vendor": "HPE", "match": r"gen\s?11\b|ilo\s?6\b",
        "identifiers": ["o:hpe:integrated_lights-out_6_firmware@{v}", "o:hp:integrated_lights-out_6@{v}"],
        "version_hint": "iLO 6 firmware, e.g. 1.62",
        "keywords": ["Integrated Lights-Out 6"],
    },
    # ---- Compute - Blade Servers / Fabric Infrastructure -----------------------------------------
    {
        # NVD has no product name for X-Series nodes; their firmware is Cisco IMC, which CVEs name.
        "key": "cisco-ucsx-node", "label": "Cisco UCS X-Series compute node (X210c, X410c)",
        "category": "Compute - Blade Servers",
        "vendor": "Cisco", "match": r"ucsx-\d{3}c|\bx[24]\d0c\b",
        "identifiers": [],
        "version_hint": "Server firmware bundle, e.g. 5.2(2.240074)",
        "keywords": ["Cisco Integrated Management Controller", "UCS X-Series"],
    },
    {
        "key": "cisco-ucs-fi", "label": "Cisco UCS Fabric Interconnect / IOM (UCS Manager)",
        "category": "Compute - Fabric Infrastructure",
        "vendor": "Cisco", "match": r"ucs-fi|fabric interconnect|6454|6536|64108|\biom\b|ucs-iom|ucsx-i-9108",
        "identifiers": ["a:cisco:unified_computing_system@{v}", "a:cisco:ucs_manager@{v}"],
        "version_hint": "UCS Manager / infrastructure bundle, e.g. 4.3(4c)",
        "keywords": ["UCS Manager"],
    },
    {
        # Intersight Managed Mode has no product name in NVD: keywords only
        "key": "cisco-ucsx-fi", "label": "Cisco UCS X-Series Direct FI (S9108)", "category": "Compute - Fabric Infrastructure",
        "vendor": "Cisco", "match": r"ucsx-s9108|s9108",
        "identifiers": [],
        "version_hint": "Intersight Managed Mode firmware, e.g. 4.3(5.240191)",
        "keywords": ["UCS X-Series", "Intersight Managed Mode"],
    },
    # ---- Storage ----------------------------------------------------------------------------------
    {
        "key": "dell-powerstore", "label": "Dell PowerStore (PowerStoreOS)", "category": "Storage - Unified Arrays",
        "vendor": "Dell", "match": r"powerstore",
        "identifiers": ["o:dell:powerstoreos@{v}", "o:dell:powerstoret_os@{v}"],
        "version_hint": "PowerStoreOS, e.g. 4.1.0.0",
        "keywords": ["Dell PowerStore"],
    },
    {
        "key": "dell-unity", "label": "Dell Unity / Unity XT / UnityVSA", "category": "Storage - Unified Arrays",
        "vendor": "Dell", "match": r"\bunity\b",
        "identifiers": ["a:dell:unity_operating_environment@{v}", "a:dell:emc_unity_operating_environment@{v}",
                        "a:dell:unity_xt_operating_environment@{v}", "a:dell:unityvsa_operating_environment@{v}"],
        "version_hint": "Unity OE, e.g. 5.4.0.0.5.094",
        "keywords": ["Dell Unity"],
    },
    {
        "key": "dell-vnx", "label": "Dell EMC VNX / CLARiiON (end of life)", "category": "Storage - Unified Arrays",
        "vendor": "Dell", "match": r"vnx|cx4|clariion",
        "identifiers": ["a:dell:emc_vnx2_operating_environment@{v}", "o:dell:emc_vnx2_firmware@{v}",
                        "o:emc:vnx2_firmware@{v}", "a:dell:emc_vnx1_operating_environment@{v}",
                        "o:emc:vnx1_firmware@{v}"],
        "version_hint": "VNX OE for File, e.g. 8.1.21.266",
        "keywords": ["VNX2 OE"],
    },
    {
        "key": "synology-dsm", "label": "Synology NAS (DSM)", "category": "Storage - NAS Devices",
        "vendor": "Synology", "match": r"synology|diskstation|rackstation",
        "identifiers": ["o:synology:diskstation_manager@{v}", "a:synology:diskstation_manager@{v}"],
        "version_hint": "DSM version with build, e.g. 7.2.2-72806-1",
        "keywords": ["Synology DiskStation Manager"],
    },
    {
        # QuTS hero versions carry an "h" (h5.1.3.2578), so it is a product of its own
        "key": "qnap-quts-hero", "label": "QNAP NAS (QuTS hero)", "category": "Storage - NAS Devices",
        "vendor": "QNAP", "match": r"quts|\bhero\b|ts-h\d",
        "identifiers": ["o:qnap:quts_hero@{v}"],
        "version_hint": "QuTS hero with build, e.g. h5.1.3.2578",
        "keywords": ["QuTS hero"],
    },
    {
        "key": "qnap-qts", "label": "QNAP NAS (QTS)", "category": "Storage - NAS Devices",
        "vendor": "QNAP", "match": r"qnap|\bqts\b",
        "identifiers": ["o:qnap:qts@{v}"],
        "version_hint": "QTS with build, e.g. 5.1.3.2578",
        "keywords": [],
    },
    # ---- File Services (before Virtualization: "NVM Filer on Hyper-V 2019" is the filer, not the host) ------------------------------------------------------------------------------
    {
        "key": "nasuni-nmc", "label": "Nasuni Management Console (NMC)", "category": "File Services - Management",
        "vendor": "Nasuni", "match": r"nasuni management console|\bnmc\b",
        "identifiers": [],
        "version_hint": "NMC version, e.g. 24.3",
        "keywords": ["Nasuni"],
    },
    {
        "key": "nasuni", "label": "Nasuni Edge Appliance / Filer (NVM)", "category": "File Services - Filer",
        "vendor": "Nasuni", "match": r"nasuni|nvm filer",
        "identifiers": [],
        "version_hint": "Nasuni Filer version, e.g. 10.1",
        "keywords": ["Nasuni"],
    },
    # ---- Network - SAN Switching ------------------------------------------------------------------
    {
        "key": "cisco-mds", "label": "Cisco MDS 9100/9200/9700 (NX-OS)", "category": "Network - SAN Switching",
        "vendor": "Cisco", "match": r"mds|ds-c9\d{3}|\b9(1(24|32|48)|396)[tv]\b|\b92(20|50)i\b|\b97(06|10|18)\b",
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
        "key": "brocade-fos", "label": "Brocade SAN switch (Fabric OS)", "category": "Network - SAN Switching",
        "vendor": "Broadcom", "match": r"brocade|fabric os|\bg[67]\d0\b|\bx[67]-\d",
        "identifiers": ["o:broadcom:fabric_operating_system@{v}", "o:broadcom:brocade_fabric_operating_system@{v}",
                        "o:brocade:fabric_os@{v}"],
        "version_hint": "FOS version, e.g. 9.2.2d  (firmwareshow)",
        "keywords": ["Brocade Fabric OS"],
    },
    # ---- Virtualization -----------------------------------------------------------------------------
    {
        "key": "vmware-esxi", "label": "VMware ESXi", "category": "Virtualization",
        "vendor": "VMware", "match": r"esxi?\b",
        "identifiers": ["o:vmware:esxi@{v}#{u}"],
        "version_hint": "Major.minor = 8.0, update = update3e  (build number goes in Build)",
        "keywords": ["VMware ESXi"],
    },
    {
        # vSAN is part of ESXi and vCenter: NVD files its CVEs there
        "key": "vmware-vsan", "label": "VMware vSAN (checked as ESXi)", "category": "Virtualization",
        "vendor": "VMware", "match": r"vsan",
        "identifiers": ["o:vmware:esxi@{v}#{u}"],
        "version_hint": "The ESXi version of the vSAN hosts: 8.0, update = update3e",
        "keywords": ["VMware vSAN"],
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
        "key": "vmware-tools", "label": "VMware Tools (in the guests)", "category": "Virtualization",
        "vendor": "VMware", "match": r"vmware tools|vm ?tools|open-vm-tools",
        "identifiers": ["a:vmware:tools@{v}"],
        "version_hint": "VMware Tools version, e.g. 12.5.0",
        "keywords": ["VMware Tools"],
    },
    {
        "key": "fortios", "label": "Fortinet FortiGate (FortiOS)", "category": "Network - Routing & Firewalls",
        "vendor": "Fortinet", "match": r"forti\s*gate|forti\s*os|\bfgt\b|\bfg-?\d",
        "identifiers": ["o:fortinet:fortios@{v}"],
        "version_hint": "FortiOS version, e.g. 7.4.3 (Dashboard > System Information > Firmware)",
        "keywords": ["FortiOS"],
    },
    {
        "key": "panos", "label": "Palo Alto Networks firewall (PAN-OS)", "category": "Network - Routing & Firewalls",
        "vendor": "Palo Alto Networks", "match": r"pan-?os|\bpa-\d|palo\s*alto.*\b(firewall|ngfw)\b",
        # NVD writes hotfixes as the update part: pan-os:11.1.2:h3
        "identifiers": ["o:paloaltonetworks:pan-os@{v}#{u}"],
        "update_label": "Hotfix",
        "version_hint": "PAN-OS 11.1.2-h3 is version 11.1.2, hotfix h3 (Dashboard > General Information)",
        "keywords": ["PAN-OS"],
    },
    {
        "key": "unifi-network", "label": "Ubiquiti UniFi Network Application", "category": "Network - Routing & Firewalls",
        "vendor": "Ubiquiti", "match": r"\bunifi\b(?!.*(video|recorder|\bnvr\b|protect)).*\b(network\s*(application|server|app)|controller)\b",
        # NVD has used three names for it over the years
        "identifiers": ["a:ui:unifi_network_application@{v}", "a:ui:unifi_network_controller@{v}", "a:ui:unifi_controller@{v}"],
        "version_hint": "The Network app's own version, e.g. 9.0.114 (UniFi Network > Settings > System)",
        "keywords": ["UniFi Network Application"],
    },
    {
        "key": "unifi-os", "label": "Ubiquiti UniFi OS (Dream Machine, Cloud Gateway, UniFi consoles)",
        "category": "Network - Routing & Firewalls",
        "vendor": "Ubiquiti", "match": r"unifi\s*os|\budm\b|udm-|dream\s*(machine|router|wall)|cloud\s*gateway|\bucg\b|\buxg\b|\bunvr\b|network video recorder|\bunifi\s*(console|express)\b",
        # NVD files a few UniFi OS records under the vendor "uni" as well as "ui"
        "identifiers": ["o:ui:unifi_os@{v}", "o:uni:unifi_os@{v}"],
        "version_hint": "The console's UniFi OS version, e.g. 4.3.6 (Settings > Control Plane > Updates)",
        "keywords": ["UniFi OS"],
    },
    {
        "key": "sdp", "label": "ManageEngine ServiceDesk Plus", "category": "IT Service Management",
        "vendor": "Zoho ManageEngine", "match": r"service\s*desk\s*plus(?!.*\bmsp\b)|\bsdp\b(?!.*\bmsp\b)",
        "identifiers": ["a:zohocorp:manageengine_servicedesk_plus@{v}#{u}"],
        "update_label": "Build",
        "version_hint": "Version 14.8 and build 14810 (Help > About shows both)",
        "keywords": ["ServiceDesk Plus"],
    },
    {
        "key": "sdp-msp", "label": "ManageEngine ServiceDesk Plus MSP", "category": "IT Service Management",
        "vendor": "Zoho ManageEngine", "match": r"service\s*desk\s*plus.*\bmsp\b",
        "identifiers": ["a:zohocorp:manageengine_servicedesk_plus_msp@{v}#{u}"],
        "update_label": "Build",
        "version_hint": "Version 14.8 and build 14810 (Help > About shows both)",
        "keywords": ["ServiceDesk Plus MSP"],
    },
    {
        "key": "win2025", "label": "Windows Server 2025", "category": "Servers - Operating Systems",
        "vendor": "Microsoft", "match": NOT_SQL + r".*(windows|hyper-v).*(2025|26100)|26100",
        "identifiers": ["o:microsoft:windows_server_2025@{v}"],
        "version_hint": "Full build incl. revision, e.g. 10.0.26100.3775  (run: winver)",
        "keywords": [],
    },
    {
        "key": "win2022", "label": "Windows Server 2022", "category": "Servers - Operating Systems",
        "vendor": "Microsoft", "match": NOT_SQL + r".*(windows|hyper-v).*(2022|20348)|20348",
        "identifiers": ["o:microsoft:windows_server_2022@{v}"],
        "version_hint": "Full build incl. revision, e.g. 10.0.20348.3453  (run: winver)",
        "keywords": [],
    },
    {
        "key": "win2019", "label": "Windows / Hyper-V Server 2019", "category": "Servers - Operating Systems",
        "vendor": "Microsoft", "match": NOT_SQL + r".*(windows|hyper-v).*(2019|17763)|17763",
        "identifiers": ["o:microsoft:windows_server_2019@{v}"],
        "version_hint": "Full build incl. revision, e.g. 10.0.17763.6893  (run: winver)",
        "keywords": [],
    },
    {
        "key": "win2016", "label": "Windows / Hyper-V Server 2016", "category": "Servers - Operating Systems",
        "vendor": "Microsoft", "match": NOT_SQL + r".*(windows|hyper-v).*(2016|14393)|14393",
        "identifiers": ["o:microsoft:windows_server_2016@{v}"],
        "version_hint": "Full build incl. revision, e.g. 10.0.14393.7785",
        "keywords": [],
    },
    # ---- VDI (Horizon and friends moved from VMware to Omnissa in 2024; NVD has some under each) -----------
    {
        "key": "horizon-client", "label": "Horizon Client", "category": "VDI",
        "vendor": "Omnissa", "match": r"horizon client",
        "identifiers": ["a:vmware:horizon_client@{v}"],
        "version_hint": "Client version, e.g. 2412 or 8.14.0",
        "keywords": ["Horizon Client"],
    },
    {
        "key": "horizon", "label": "Horizon Connection Server / Agent", "category": "VDI",
        "vendor": "Omnissa", "match": r"horizon|connection server",
        "identifiers": ["a:vmware:horizon@{v}"],
        "version_hint": "Horizon version, e.g. 2412 or 8.14.0",
        "keywords": ["Omnissa Horizon", "Horizon Agent"],
    },
    {
        "key": "uag", "label": "Unified Access Gateway (UAG)", "category": "VDI",
        "vendor": "Omnissa", "match": r"\buag\b|unified access gateway",
        "identifiers": ["a:omnissa:unified_access_gateway@{v}", "a:vmware:unified_access_gateway@{v}"],
        "version_hint": "UAG version, e.g. 2503",
        "keywords": ["Unified Access Gateway"],
    },
    {
        "key": "app-volumes", "label": "App Volumes (Manager / Agent)", "category": "VDI",
        "vendor": "Omnissa", "match": r"app ?volumes",
        "identifiers": ["a:vmware:app_volumes@{v}"],
        "version_hint": "App Volumes version, e.g. 2412",
        "keywords": ["App Volumes"],
    },
    {
        "key": "dem", "label": "Dynamic Environment Manager (DEM / UEM)", "category": "VDI",
        "vendor": "Omnissa", "match": r"\bdem\b|dynamic environment manager|\buem\b|user environment manager",
        "identifiers": [],
        "version_hint": "DEM version, e.g. 2412",
        "keywords": ["Dynamic Environment Manager"],
    },
    # ---- Backup / Disaster Recovery ----------------------------------------------------------------
    {
        "key": "avamar", "label": "Dell Avamar", "category": "Backup - Software",
        "vendor": "Dell", "match": r"avamar",
        "identifiers": ["a:dell:avamar_server@{v}", "a:dell:avamar@{v}", "a:dell:emc_avamar_server@{v}"],
        "version_hint": "Avamar server, e.g. 19.10",
        "keywords": ["Dell Avamar"],
    },
    {
        "key": "dell-ppdm", "label": "Dell PowerProtect Data Manager (PPDM)", "category": "Backup - Software",
        "vendor": "Dell", "match": r"ppdm|powerprotect data manager|dm5500",
        "identifiers": ["a:dell:powerprotect_data_manager@{v}"],
        "version_hint": "PPDM version, e.g. 19.21",
        "keywords": ["PowerProtect Data Manager"],
    },
    {
        "key": "rubrik", "label": "Rubrik CDM", "category": "Backup - Software",
        "vendor": "Rubrik", "match": r"rubrik",
        "identifiers": ["a:rubrik:cloud_data_management@{v}", "a:rubrik:cdm@{v}"],
        "version_hint": "CDM version, e.g. 9.1.2",
        "keywords": ["Rubrik CDM"],
    },
    {
        "key": "dell-datadomain", "label": "Dell PowerProtect DD / Data Domain (DD OS)", "category": "Backup - Appliances",
        "vendor": "Dell", "match": r"data ?domain|powerprotect dd|\bdd\d{4}\b|\bddve\b|\bdd[ -]os\b",
        "identifiers": ["o:dell:data_domain_operating_system@{v}", "o:dell:emc_data_domain_os@{v}",
                        "a:dell:powerprotect_data_domain@{v}"],
        "version_hint": "DD OS version, e.g. 7.13.1.90",
        "keywords": ["PowerProtect Data Domain"],
    },
    {
        "key": "dell-idpa", "label": "Dell EMC IDPA (end of life)", "category": "Backup - Integrated Systems",
        "vendor": "Dell", "match": r"idpa|integrated data protection",
        "identifiers": ["a:dell:emc_integrated_data_protection_appliance@{v}",
                        "o:dell:emc_integrated_data_protection_appliance_firmware@{v}"],
        "version_hint": "IDPA version, e.g. 2.7.6",
        "keywords": ["Integrated Data Protection Appliance"],
    },
    {
        # No Zerto CVE in NVD yet: the keyword is the watch
        "key": "zerto", "label": "Zerto", "category": "Disaster Recovery - Software",
        "vendor": "HPE", "match": r"zerto",
        "identifiers": [],
        "version_hint": "Zerto version, e.g. 10.0 U7",
        "keywords": ["Zerto"],
    },
    # ---- Monitoring -----------------------------------------------------------------------------------
    {
        "key": "spaceobserver", "label": "SpaceObServer", "category": "Monitoring - Storage Analytics",
        "vendor": "JAM Software", "match": r"space ?ob(server)?",
        "identifiers": [],
        "version_hint": "SpaceObServer version, e.g. 8.1",
        "keywords": ["SpaceObServer"],
    },
    {
        "key": "cisco-intersight", "label": "Cisco Intersight Virtual Appliance / Assist",
        "category": "Monitoring - Infrastructure Mgmt",
        "vendor": "Cisco", "match": r"intersight",
        "identifiers": ["a:cisco:intersight_virtual_appliance@{v}", "a:cisco:intersight_private_virtual_appliance@{v}"],
        "version_hint": "Appliance version, e.g. 1.0.9-589",
        "keywords": ["Cisco Intersight"],
    },
    {
        "key": "dell-scg", "label": "Dell Secure Connect Gateway / ESRS", "category": "Monitoring - Support Gateways",
        "vendor": "Dell", "match": r"esrs|secure remote services|secure connect gateway|\bscg\b",
        "identifiers": ["a:dell:secure_connect_gateway@{v}", "a:dell:emc_secure_remote_services@{v}",
                        "a:emc:secure_remote_services@{v}"],
        "version_hint": "SCG / ESRS version, e.g. 5.36.00.16",
        "keywords": ["Secure Connect Gateway"],
    },
    {
        "key": "vmware-aria-ops", "label": "VMware Aria Operations (vRealize Operations)",
        "category": "Monitoring - Virtualization",
        "vendor": "VMware", "match": r"aria op|vrealize operations|vrops",
        "identifiers": ["a:vmware:aria_operations@{v}", "a:vmware:vrealize_operations@{v}",
                        "a:vmware:vrealize_operations_manager@{v}"],
        "version_hint": "Version, e.g. 8.18.2",
        "keywords": ["Aria Operations"],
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
