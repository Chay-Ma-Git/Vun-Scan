"""Finding workflow. Modelled on DefectDojo / Dependency-Track / CISA VEX states."""

STATUSES = {
    "new":           {"label": "New",                     "group": "open",    "help": "Found by a scan, nobody has looked yet."},
    "triage":        {"label": "Under review",            "group": "open",    "help": "Someone is checking whether it really applies."},
    "in_progress":   {"label": "Remediation in progress", "group": "open",    "help": "Patch/upgrade is planned or under way."},
    "mitigated":     {"label": "Mitigated",               "group": "handled", "help": "Compensating control in place (ACL, feature disabled, isolated VLAN)."},
    "risk_accepted": {"label": "Risk accepted",           "group": "handled", "help": "Accepted by an owner until an expiry date, then it returns to review."},
    "eol":           {"label": "Out of warranty / EOL",   "group": "handled", "help": "Vendor support or warranty ended; no fix is coming. Track replacement."},
    "not_affected":  {"label": "Not affected",            "group": "handled", "help": "False positive or vulnerable feature not used. Stays suppressed in future scans."},
    "resolved":      {"label": "Resolved",                "group": "closed",  "help": "Fixed. Set automatically when the asset's version no longer matches."},
}
OPEN = [k for k, v in STATUSES.items() if v["group"] == "open"]
HANDLED = [k for k, v in STATUSES.items() if v["group"] == "handled"]
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CATEGORIES = ["Compute", "Storage", "SAN switch", "Network", "Virtualization", "Backup", "GPU / AI", "Software", "Other"]
