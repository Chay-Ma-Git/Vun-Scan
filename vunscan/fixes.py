"""What a person should do about a finding: is there a fix to install, and which version?

One honest answer per finding, from the best source available:

- "released":  NVD (or Cisco, or OSV) names the first fixed version for the range this asset is in.
- "already":   the vendor's own text names a fixed version the asset already runs (likely resolved: check).
- "newer":     the vendor's text says which versions are affected, and the asset runs a newer one.
- "text_fix":  the vendor's text names a fixed version (not yet confirmed by NVD's version data).
- "no_fix":    NVD lists affected versions but names no fixed version yet.
- "unknown":   nothing says; read the advisory.

The vendor-text answers come from the CVE description ("Version 7.3.83 and earlier", "Update ... to Version
7.5.187 or later"). They are labelled as such: a person confirms them, they never close a finding.
"""
from __future__ import annotations

import json
import re

from . import versions

# possessive (++, *+: Python 3.11+): a long run of digits can't be re-split in every way (no slow backtracking)
V = r"(?<![\d.])v?(\d++(?:\.\d++)++(?:\(\w+\))?+[0-9A-Za-z\-]*+)"
# "Update UniFi Network to Version 7.5.187 or later", "upgrade to version 2.14.12", "fixed in 9.4(3)"
FIX_RE = re.compile(r"(?:\b(?:upgrade|update)\b[^.;:]{0,80}?\bto\s+(?:version\s+|release\s+)?" + V +
                    r"\.?\s*(?:or\s+(?:later|higher|newer|above|greater)|and\s+later)"
                    r"|\bfixed\s+in\s+(?:version\s+|release\s+)?" + V + ")", re.I)
# "(Version 7.3.83 and earlier)", "versions 7.5.176. and earlier", "7.3.83 and prior"
UPTO_RE = re.compile(r"(?:versions?\s+)?" + V + r"\.?\s+and\s+(?:earlier|prior|older|below)", re.I)

STATES = {
    "released": ("good", "Fix released"),
    # Read from the vendor's own words, never confirmed by NVD's version data: a hint to check, never a
    # reassurance. A description can name several products and branches, so it can be read wrongly.
    "already": ("", "Check: may be fixed"),
    "newer": ("", "Check: may not apply"),
    "text_fix": ("accent", "Fix named by vendor"),
    "no_fix": ("warn", "No fixed version yet"),
    "listed": ("", "Fix not named"),
    "unknown": ("", "Fix not known"),
}


def _clean(v: str) -> str:
    return v.rstrip(".").strip()


def from_text(description: str) -> dict:
    """The fixed version and the newest affected version the vendor's text names, if any."""
    text = description or ""
    fixes = [_clean(a or b) for a, b in FIX_RE.findall(text)]
    upto = [_clean(v) for v in UPTO_RE.findall(text)]
    return {"fixed": fixes[0] if fixes else "", "upto": max(upto, key=versions.sort_key) if upto else ""}


def _open_ended(configurations_json: str, criteria: list[str]) -> tuple[str, str]:
    """How NVD describes the affected versions for the matched criteria, when it names no fix:
    ("incl", "7.3.83") up to and including a version; ("all", "") every version; ("listed", "8.0 update3e")
    one release at a time (VMware style: newer releases may well be fixed); ("", "") a fix is named."""
    try:
        configs = json.loads(configurations_json or "[]")
    except ValueError:
        return "", ""
    upto, listed, every = "", [], False
    for cfg in configs:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("criteria") not in criteria or not m.get("vulnerable", True):
                    continue
                if m.get("versionEndExcluding"):
                    continue
                inc = m.get("versionEndIncluding")
                if inc:
                    upto = max([upto, inc.replace("\\", "")], key=lambda v: versions.sort_key(v) if v else versions.sort_key("0"))
                elif not m.get("versionStartIncluding") and not m.get("versionStartExcluding"):
                    f = m["criteria"].split(":")
                    if len(f) > 6 and f[5] not in ("*", "-", ""):
                        listed.append(" ".join(x.replace("\\", "") for x in f[5:7] if x not in ("*", "-")))
                    else:
                        every = True
    if upto:
        return "incl", upto
    if every:
        return "all", ""
    if listed:
        return "listed", max(listed, key=versions.sort_key)
    return "", ""


def state(f, version: str) -> dict:
    """f: a finding row with fixed_in, confidence, matched, description, configurations (cves.configurations).
    version: what the asset runs. Returns {code, tone, label, detail, target}."""
    def out(code, detail, target=""):
        tone, label = STATES[code]
        return {"code": code, "tone": tone, "label": label, "detail": detail, "target": target}

    fixed = (f["fixed_in"] or "").strip()
    if fixed:
        first = min((x.strip() for x in fixed.split(",") if x.strip()), key=versions.sort_key)
        return out("released", f"Upgrade to {fixed} or later.", first)
    criteria = [c for c in (f["matched"] or "").split("\n") if c]
    desc = f["description"] or ""
    # The vendor's text is only used when NVD's version data hasn't confirmed or ruled anything (a keyword
    # match), and only when it is simple: one "and earlier" / "or later", no ranges or several branches.
    simple = not re.search(r"\bthrough\b|\bbefore\b|\bprior to\b|\d\s+to\s+\d|\bbuild\b|\bupdate\s+\d", desc, re.I)
    text = from_text(desc) if not criteria and simple else {"fixed": "", "upto": ""}
    usable = versions.usable(version)
    if text["fixed"]:
        if usable and versions.compare(version, text["fixed"]) >= 0:
            return out("already", f"The vendor's description says {text['fixed']} fixes it, and you run {version}. "
                                  "NVD hasn't confirmed this: read the advisory, then mark it Resolved or Not affected "
                                  "if it really doesn't apply.")
        return out("text_fix", f"The vendor's description says to update to {text['fixed']} or later. "
                               "NVD hasn't confirmed the version ranges yet.", text["fixed"])
    if text["upto"] and usable and versions.compare(version, text["upto"]) > 0:
        return out("newer", f"The vendor's description lists {text['upto']} and earlier as affected, and you run "
                            f"{version}. NVD hasn't confirmed this: read the advisory before marking it Not affected.")
    kind, upto = _open_ended(f["configurations"] if "configurations" in f.keys() else "", criteria)
    if kind == "incl":
        return out("no_fix", f"NVD lists versions up to and including {upto} as affected and names no fixed "
                             "version yet. Check the vendor advisory for a release date or a workaround.")
    if kind == "listed":
        return out("listed", f"NVD lists the affected releases one by one (the newest is {upto}) and doesn't name "
                             "the fix. A later release may contain it: check the vendor advisory.")
    if kind == "all" or text["upto"]:
        return out("no_fix", "No fixed version is named yet. Check the vendor advisory for a release date or a "
                             "workaround.")
    return out("unknown", "Nothing names a fixed version yet. Read the vendor advisory linked below.")


def plan(rows) -> list[dict]:
    """One line per asset group: what to upgrade to, and how much that fixes. rows: open findings with
    asset_id, asset, quantity, version, severity, kev, plus what state() needs."""
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    by_asset: dict[int, dict] = {}
    for r in rows:
        a = by_asset.setdefault(r["asset_id"], {"asset_id": r["asset_id"], "asset": r["asset"], "quantity": r["quantity"],
                                                "version": r["version"], "open": 0, "kev": 0, "worst": 9,
                                                "targets": [], "fixed_by_target": 0, "no_fix": 0, "check": 0})
        st = state(r, r["version"])
        a["open"] += 1
        a["kev"] += 1 if r["kev"] else 0
        a["worst"] = min(a["worst"], sev_rank.get((r["severity"] or "").upper(), 4))
        if st["code"] in ("released", "text_fix") and st["target"]:
            a["targets"].append((st["target"], st["code"] == "released"))
        elif st["code"] == "no_fix":
            a["no_fix"] += 1
        else:   # including what the vendor's text hints at: a person checks it
            a["check"] += 1
    out = []
    for a in by_asset.values():
        if a["targets"]:
            a["target"] = max((t for t, _ in a["targets"]), key=versions.sort_key)
            a["fixed_by_target"] = len(a["targets"])
            a["target_confirmed"] = all(ok for _, ok in a["targets"])
        else:
            a["target"], a["target_confirmed"] = "", False
        out.append(a)
    out.sort(key=lambda a: (-a["kev"], a["worst"], not a["target"], -a["open"], a["asset"].lower()))
    return out
