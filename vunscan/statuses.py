"""Finding workflow. Modelled on DefectDojo / Dependency-Track / CISA VEX states."""
import re

STATUSES = {
    "new":           {"label": "New",                     "group": "open",    "help": "Found by a scan, nobody has looked yet."},
    "triage":        {"label": "Under review",            "group": "open",    "help": "Someone is checking whether it really applies."},
    "in_progress":   {"label": "Fix in progress",         "group": "open",    "help": "Patch/upgrade is planned or under way."},
    "mitigated":     {"label": "Mitigated",               "group": "handled", "help": "Compensating control in place (ACL, feature disabled, isolated VLAN)."},
    "risk_accepted": {"label": "Risk accepted",           "group": "handled", "help": "Accepted by an owner until an expiry date, then it returns to review."},
    "eol":           {"label": "Out of warranty / EOL",   "group": "handled", "help": "Vendor support or warranty ended; no fix is coming. Track replacement."},
    "not_affected":  {"label": "Not affected",            "group": "handled", "help": "False positive or vulnerable feature not used. Stays suppressed in future scans."},
    "resolved":      {"label": "Resolved",                "group": "closed",  "help": "Fixed. Set automatically when the asset's version no longer matches."},
}
# A decision that needs a written reason, and one only an admin makes. The server enforces these; the
# pages read the same lists (passed in), so a form never asks for less, or more, than the server accepts.
NEEDS_NOTE = ["mitigated", "risk_accepted", "not_affected"]
ADMIN_ONLY = ["risk_accepted"]
OPEN = [k for k, v in STATUSES.items() if v["group"] == "open"]
HANDLED = [k for k, v in STATUSES.items() if v["group"] == "handled"]
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
# The team's own maintenance areas, so findings group the way the work is planned.
CATEGORIES = [
    "Compute - Rack Servers", "Compute - Blade Servers", "Compute - Fabric Infrastructure",
    "Storage - Unified Arrays", "Storage - NAS Devices",
    "Network - SAN Switching", "Network - Routing & Firewalls", "Network",
    "Servers - Operating Systems", "IT Service Management",
    "Virtualization", "VDI",
    "Backup - Software", "Backup - Appliances", "Backup - Integrated Systems",
    "Disaster Recovery - Software",
    "File Services - Management", "File Services - Filer",
    "Monitoring - Storage Analytics", "Monitoring - Infrastructure Mgmt", "Monitoring - Support Gateways",
    "Monitoring - Virtualization",
    "GPU / AI", "Software", "Other",
]
# Names used before the categories above. Old spreadsheets still import; the upgrade moves old rows across.
LEGACY_CATEGORIES = {"Compute": "Compute - Rack Servers", "Storage": "Storage - Unified Arrays",
                     "SAN switch": "Network - SAN Switching", "Backup": "Backup - Software"}


def _norm(name: str) -> str:
    return re.sub(r"\s*[-\u2013\u2014]\s*", "-", " ".join(name.split())).lower()


def known_category(name: str) -> str:
    """The category as VunScan spells it, or '' if it is not one. Case and spacing around the dash are ignored."""
    key = _norm(name)
    return next((c for c in CATEGORIES if _norm(c) == key), "") or \
        next((new for old, new in LEGACY_CATEGORIES.items() if _norm(old) == key), "")
