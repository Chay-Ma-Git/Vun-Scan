"""Product names a person can read, for NVD's product identifiers.

NVD names products like "o:ui:unifi_os" or "a:zohocorp:manageengine_servicedesk_plus". People should see
"Ubiquiti UniFi OS" and "ManageEngine ServiceDesk Plus", and only see the identifier when they ask for it.
"""
from __future__ import annotations

import re

# NVD vendor slug -> the name people use. Anything not here is title-cased.
VENDORS = {
    "ui": "Ubiquiti", "uni": "Ubiquiti", "ubnt": "Ubiquiti", "ubiquiti": "Ubiquiti",
    "zohocorp": "Zoho", "microsoft": "Microsoft", "cisco": "Cisco", "vmware": "VMware", "omnissa": "Omnissa",
    "dell": "Dell", "emc": "Dell EMC", "hp": "HP", "hpe": "HPE", "broadcom": "Broadcom", "brocade": "Brocade",
    "synology": "Synology", "qnap": "QNAP", "rubrik": "Rubrik", "fortinet": "Fortinet",
    "paloaltonetworks": "Palo Alto Networks", "juniper": "Juniper", "citrix": "Citrix", "netapp": "NetApp",
    "nvidia": "NVIDIA", "ivanti": "Ivanti", "veeam": "Veeam", "sophos": "Sophos", "sonicwall": "SonicWall",
    "f5": "F5", "checkpoint": "Check Point", "aruba": "Aruba", "arubanetworks": "Aruba", "lenovo": "Lenovo",
    "supermicro": "Supermicro", "apache": "Apache", "oracle": "Oracle", "redhat": "Red Hat",
    "canonical": "Canonical", "linux": "Linux", "python": "Python", "nasuni": "Nasuni", "zerto": "Zerto",
    "atlassian": "Atlassian", "solarwinds": "SolarWinds", "manageengine": "ManageEngine",
}
# Words with a fixed spelling inside product names.
WORDS = {
    "unifi": "UniFi", "os": "OS", "nx-os": "NX-OS", "ios": "IOS", "xe": "XE", "esxi": "ESXi", "idrac": "iDRAC",
    "idrac8": "iDRAC8", "idrac9": "iDRAC9", "idrac10": "iDRAC10", "vcenter": "vCenter", "vsan": "vSAN",
    "manageengine": "ManageEngine", "servicedesk": "ServiceDesk", "msp": "MSP", "ucs": "UCS", "mds": "MDS",
    "nvr": "NVR", "udm": "UDM", "dsm": "DSM", "qts": "QTS", "quts": "QuTS", "dd": "DD", "cdm": "CDM",
    "powerstore": "PowerStore", "powerstoreos": "PowerStoreOS", "powerprotect": "PowerProtect", "vnx": "VNX",
    "vnx2": "VNX2", "fortios": "FortiOS", "fortigate": "FortiGate", "fortinet": "Fortinet", "pan-os": "PAN-OS", "junos": "Junos", "api": "API", "sql": "SQL",
    "iis": "IIS", "smb": "SMB", "vpn": "VPN", "ssl": "SSL", "http": "HTTP", "xdr": "XDR", "netscaler": "NetScaler",
    "adc": "ADC", "fabric_os": "Fabric OS", "ilo": "iLO", "cimc": "CIMC", "fi": "FI", "uag": "UAG",
}
KINDS = {"o": "operating system / firmware", "a": "application", "h": "hardware model"}


def _words(product: str) -> str:
    out = []
    for w in re.split(r"[_\s]+", product.replace("\\", "")):
        if not w:
            continue
        low = w.lower()
        if low in WORDS:
            out.append(WORDS[low])
        elif re.fullmatch(r"[a-z]+\d*", low) and len(low) > 3:
            out.append(low.capitalize())
        elif "-" in low:
            out.append("-".join(WORDS.get(x, x.capitalize() if x.isalpha() else x)
                                for x in low.split("-")))
        else:
            out.append(w.upper() if len(w) <= 3 and w.isalpha() else w)
    return " ".join(out)


def vendor_name(slug: str) -> str:
    slug = (slug or "").lower().replace("\\", "")
    return VENDORS.get(slug) or _words(slug)


def product_name(identifier: str) -> str:
    """'o:ui:unifi_os@{v}' -> 'Ubiquiti UniFi OS'. 'h:cisco:{hw}' -> 'Cisco hardware model (from the Model field)'."""
    ident = (identifier or "").split("@")[0].split("#")[0]
    if ident.startswith("cpe:2.3:"):
        ident = ":".join(ident.split(":")[2:5])
    parts = ident.split(":")
    if len(parts) < 3:
        return identifier
    part, vendor, product = parts[0], parts[1], ":".join(parts[2:])
    v = vendor_name(vendor)
    if product == "{hw}":
        return f"{v} hardware model (from the Model field)"
    p = _words(product)
    # "ManageEngine ServiceDesk Plus" already carries its brand: don't say "Zoho ManageEngine ..." twice over
    return p if p.lower().startswith(v.lower()) or (vendor == "zohocorp" and p.startswith("ManageEngine")) else f"{v} {p}"


def kind(identifier: str) -> str:
    ident = identifier or ""
    if ident.startswith("cpe:2.3:"):
        ident = ":".join(ident.split(":")[2:5])
    return KINDS.get(ident.split(":")[0], "")


def clean_title(title: str) -> str:
    """NVD dictionary titles carry one example version ('Ubiquiti UniFi OS 3.1'): drop it, since the
    product type covers every version."""
    t = re.sub(r"\s+(?:v(?:ersion)?\s*)?\d[\w.()\-]*(?:\s+(?:update|sp|build)\s*\w+)?$", "", (title or "").strip(), flags=re.I)
    return re.sub(r"\s+for\s+\w+(?:\s+\w+)?$", lambda m: m.group(0), t).strip() or (title or "").strip()
