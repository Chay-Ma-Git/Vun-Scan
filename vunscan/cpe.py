"""CPE 2.3 parsing and evaluation of NVD applicability statements.

An asset is described by one or more *identities* (``part:vendor:product`` plus a
version), e.g. NX-OS 9.4(2) running on MDS 9132T hardware. Each CVE in NVD carries
``configurations``: trees of CPE match criteria joined with AND/OR. We evaluate
those trees locally against the identities, which is the same approach NVD and
Dependency-Track use, but works offline from our cache.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import versions

PART_LABELS = {"o": "OS / firmware", "a": "Application", "h": "Hardware"}

CONFIRMED = "confirmed"            # version is inside an affected range
PLATFORM_UNVERIFIED = "platform"   # software matches; CVE limits platforms and asset has no hardware ID
VERSION_UNKNOWN = "version_unknown"  # product matches but asset has no version recorded
KEYWORD = "keyword"                # NVD has not analysed the CVE yet; matched by keyword

CONFIDENCE_LABELS = {
    CONFIRMED: "Version match",
    PLATFORM_UNVERIFIED: "Platform unverified",
    VERSION_UNKNOWN: "Version unknown",
    KEYWORD: "Keyword watch",
}
CONFIDENCE_RANK = {CONFIRMED: 0, PLATFORM_UNVERIFIED: 1, VERSION_UNKNOWN: 2, KEYWORD: 3}


def split_cpe(cpe: str) -> list[str]:
    parts = re.split(r"(?<!\\):", cpe)
    parts += ["*"] * (13 - len(parts))
    return parts


@dataclass
class Identity:
    part: str
    vendor: str
    product: str
    version: str = ""
    update: str = ""

    @property
    def key(self) -> str:
        return f"{self.part}:{self.vendor}:{self.product}"

    @property
    def match_string(self) -> str:
        return f"cpe:2.3:{self.key}"

    def __str__(self) -> str:
        s = self.key
        if self.version:
            s += f"@{self.version}"
        if self.update:
            s += f"#{self.update}"
        return s

    @classmethod
    def parse(cls, text: str) -> "Identity":
        """Parse ``o:cisco:nx-os@9.4(2)#update`` or a full ``cpe:2.3:...`` string."""
        text = text.strip()
        if text.lower().startswith("cpe:2.3:"):
            f = split_cpe(text)
            ver = "" if f[5] in ("*", "-", "") else versions.unescape(f[5])
            upd = "" if f[6] in ("*", "-", "") else versions.unescape(f[6])
            return cls(f[2].lower(), f[3].lower(), f[4].lower(), ver, upd)
        upd = ""
        if "#" in text:
            text, upd = text.split("#", 1)
        ver = ""
        if "@" in text:
            text, ver = text.split("@", 1)
        bits = [b.strip().lower() for b in text.split(":")]
        if len(bits) != 3 or bits[0] not in PART_LABELS or not bits[1] or not bits[2]:
            raise ValueError(f"Identifier must look like o:vendor:product@version, got {text!r}")
        return cls(bits[0], bits[1], bits[2], ver.strip(), upd.strip())


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", versions.unescape(s).lower())


@dataclass
class MatchResult:
    matched: bool
    confidence: str = CONFIRMED
    criteria: list[str] = field(default_factory=list)


def _criterion_hits(m: dict, identities: list[Identity]) -> tuple[bool, bool, Identity | None]:
    """Return (hit, version_unknown, identity) for a single cpeMatch entry."""
    f = split_cpe(m.get("criteria", ""))
    part, vendor, product, ver, upd = f[2], f[3].lower(), f[4].lower(), f[5], f[6]
    rng = {
        "start_incl": m.get("versionStartIncluding"),
        "start_excl": m.get("versionStartExcluding"),
        "end_incl": m.get("versionEndIncluding"),
        "end_excl": m.get("versionEndExcluding"),
    }
    has_range = any(rng.values())
    for ident in identities:
        if part not in ("*", ident.part) or vendor != ident.vendor or product != ident.product:
            continue
        if ident.part == "h" and not has_range:
            return True, False, ident
        if has_range:
            if not ident.version:
                return True, True, ident
            if versions.in_range(ident.version, **rng):
                return True, False, ident
            continue
        if ver in ("*", "-", ""):
            return True, False, ident
        if not ident.version:
            return True, True, ident
        if not versions.equal(ver, ident.version):
            continue
        if upd not in ("*", "-", ""):
            if not ident.update:
                return True, True, ident  # NVD lists specific updates; we don't know which one we run
            if _norm(upd) != _norm(ident.update):
                continue
        return True, False, ident
    return False, False, None


def _eval_node(node: dict, identities: list[Identity]) -> tuple[bool, bool, list[str]]:
    """Evaluate one node. Returns (satisfied, version_unknown, vulnerable criteria hit)."""
    op = (node.get("operator") or "OR").upper()
    results = []
    unknown = False
    hits: list[str] = []
    for m in node.get("cpeMatch", []):
        hit, unk, _ = _criterion_hits(m, identities)
        results.append(hit)
        if hit:
            unknown = unknown or unk
            if m.get("vulnerable", True):
                hits.append(m.get("criteria", ""))
    ok = all(results) if op == "AND" and results else any(results)
    if node.get("negate"):
        ok = not ok
    return ok, unknown, hits


def _is_platform_node(node: dict) -> bool:
    matches = node.get("cpeMatch", [])
    return bool(matches) and all(not m.get("vulnerable", True) for m in matches)


def evaluate(configurations: list[dict], identities: list[Identity]) -> MatchResult:
    """Decide whether a CVE's configurations apply to an asset's identities."""
    has_hw = any(i.part == "h" for i in identities)
    best: MatchResult | None = None
    for cfg in configurations or []:
        nodes = cfg.get("nodes", [])
        op = (cfg.get("operator") or "OR").upper()
        evaluated = [(n, *_eval_node(n, identities)) for n in nodes]
        hits = [c for _, ok, _, h in evaluated if ok for c in h]
        unknown = any(u for _, ok, u, _ in evaluated if ok)
        if op == "AND":
            sw_nodes = [e for e in evaluated if not _is_platform_node(e[0])]
            pf_nodes = [e for e in evaluated if _is_platform_node(e[0])]
            sw_ok = bool(sw_nodes) and all(ok for _, ok, _, _ in sw_nodes)
            pf_ok = all(ok for _, ok, _, _ in pf_nodes)
            if not sw_ok or not hits:
                continue
            if pf_ok:
                conf = VERSION_UNKNOWN if unknown else CONFIRMED
            elif has_hw:
                continue  # asset hardware is known and is not one of the listed platforms
            else:
                conf = PLATFORM_UNVERIFIED
        else:
            if not any(ok for _, ok, _, _ in evaluated) or not hits:
                continue
            conf = VERSION_UNKNOWN if unknown else CONFIRMED
        res = MatchResult(True, conf, sorted(set(hits)))
        if best is None or CONFIDENCE_RANK[conf] < CONFIDENCE_RANK[best.confidence]:
            best = res
    return best or MatchResult(False)
