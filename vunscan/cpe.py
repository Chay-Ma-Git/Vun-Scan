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
PLATFORM_UNVERIFIED = "platform"   # software matches; CVE limits platform/edition and we cannot check it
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


# CPE fields after version/update: edition, language, sw_edition, target_sw, target_hw, other.
# Assets do not record these, so a criterion that narrows by one of them can be shown but never confirmed.
_NARROWING = (7, 8, 9, 10, 11, 12)


def _wild(v: str) -> bool:
    return v in ("*", "-", "")


def same_product(criterion_product: str, ident: Identity) -> bool:
    """Hardware names in NVD come long and short (mds_9132t, mds_9132t_32-gbps_multilayer_fabric_switch)."""
    if criterion_product == ident.product:
        return True
    return ident.part == "h" and criterion_product.startswith(ident.product + "_")


def hardware_names(configurations: list[dict]) -> set[str]:
    """Every hardware ``h:vendor:product`` a CVE's configurations mention."""
    out = set()
    for cfg in configurations or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                f = split_cpe(m.get("criteria", ""))
                if f[2] == "h":
                    out.add(f"h:{f[3].lower()}:{f[4].lower()}")
    return out


def mentions(configurations: list[dict], identities: list[Identity]) -> bool:
    """Does any affected criterion name one of the asset's vendor:product pairs? If not, NVD's data
    says nothing about this asset either way, and only a keyword match can apply."""
    for cfg in configurations or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable", True):
                    continue
                f = split_cpe(m.get("criteria", ""))
                if any(f[3].lower() == i.vendor and same_product(f[4].lower(), i) for i in identities):
                    return True
    return False


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", versions.unescape(s).lower())


@dataclass
class MatchResult:
    matched: bool
    confidence: str = CONFIRMED
    criteria: list[str] = field(default_factory=list)


def _update_check(upd: str, ident: Identity) -> str:
    """'ok', 'unknown' or 'no' for the update field of a criterion."""
    if upd in ("*", ""):
        return "ok"
    if upd == "-":   # the release itself, no update (e.g. ESXi 8.0 GA): not 8.0 update 3e
        return "ok" if _norm(ident.update) in ("", "ga") else "no"
    if not ident.update:
        return "unknown"  # NVD lists specific updates; we don't know which one we run
    return "ok" if versions.equal(upd, ident.update) else "no"   # "U3e" == "update3e" == "update_3e"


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
        if part not in ("*", ident.part) or vendor != ident.vendor or not same_product(product, ident):
            continue
        known = versions.usable(ident.version)   # "unknown" / "n/a" typed as a version = no version
        if ident.part == "h" and not has_range:
            # A hardware revision is rarely recorded: only a recorded, different one rules it out.
            if not _wild(ver) and known and not versions.equal(ver, ident.version):
                continue
            return True, False, ident
        if has_range:
            if not known:
                return True, True, ident
            if not _in_range(ident, rng):
                continue
        elif not _wild(ver):
            if not known:
                return True, True, ident
            if not versions.equal(ver, ident.version):
                # NVD splits "11.1.2-h1" (PAN-OS hotfix) or "5.1.3.2578 build 20231110" (QNAP) into a version
                # and an update; a person types them as one. They are the same release: a missed match here
                # is a missed vulnerability.
                if not (not _wild(upd) and not ident.update and versions.equal(f"{ver} {upd}", ident.version)):
                    continue
                return True, False, ident
        if ver == "-" and not has_range and known:
            # "-" is "no version given" (often a 2020-era listing of a whole product line): it neither
            # confirms nor rules out the version this asset runs. A person checks it.
            return True, True, ident
        # Any version of the product, or a version that fits: the update restriction still applies.
        upd_state = _update_check(upd, ident)
        if upd_state == "no" and has_range and upd == "-" and ident.update:
            # A range of releases marked "no update" (PAN-OS 11.1.0 up to 11.1.16, hotfix "-") says nothing
            # about the hotfixes in between: 11.1.2-h1 is neither confirmed nor ruled out. Missing information
            # never rules a CVE out, so a person checks it. (Records that list each affected hotfix, like
            # CVE-2024-3400, do so with exact versions, not ranges, and are still decided exactly.)
            return True, True, ident
        if upd_state == "no":
            continue
        return True, upd_state == "unknown", ident
    return False, False, None


_UPD = re.compile(r"[ _-]?(?:update|u)[ _-]?(?=\d)", re.I)


def _in_range(ident: Identity, rng: dict) -> bool:
    (v,), bounds = _with_update(ident, rng)
    return versions.in_range(v, **bounds)


def _with_update(ident: Identity, rng: dict) -> tuple:
    """NVD writes some ranges with the update level in the bound (vCenter: from 6.0 up to 6.0_u3c). An asset
    recorded as 6.0 + update U3e is then compared as 6.0_u3e, not as plain 6.0 (which is before 6.0_u3c)."""
    bounds = {k: _UPD.sub("_u", v) if isinstance(v, str) else v for k, v in rng.items()}
    num = _UPD.sub("", (ident.update or "").strip().lower(), count=1)
    if num[:1].isdigit() and any(isinstance(v, str) and "_u" in v for v in bounds.values()):
        return (f"{ident.version}_u{num}",), bounds
    return (ident.version,), rng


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


def _narrowed(criteria: list[str]) -> bool:
    return any(not _wild(split_cpe(c)[i]) for c in criteria for i in _NARROWING)


def _hardware_list_vendors(nodes) -> set[str]:
    """Vendors of the failed platform nodes that are pure hardware lists. Only such a list can rule
    the asset out: a failed non-hardware condition (another product we may simply not record) can't."""
    out = set()
    for n in nodes:
        fields = [split_cpe(m.get("criteria", "")) for m in n[0].get("cpeMatch", [])]
        if fields and all(f[2] == "h" for f in fields):
            out |= {f[3].lower() for f in fields}
    return out


def _family_covers(listed: str, product: str) -> bool:
    """A platform list can name a series instead of each model: mds_9000 for an mds_9132t, ucs_6400 for a
    ucs_6454. Such a name may include the asset's model, so it can't rule the asset out. Another line
    (nexus_9000 for an mds_9132t) still can."""
    a, b = listed.split("_"), product.split("_")
    if len(a) < 2 or len(b) < 2 or a[0] != b[0]:
        return False
    if any(t in ("series", "family") for t in a[1:]):
        return True
    m = re.fullmatch(r"(\d+?)0+", a[1])
    return bool(m) and b[1].startswith(m.group(1)) and b[1] != a[1]


def _listed_hardware(nodes, vendors: set[str]) -> set[str]:
    return {f[4].lower() for n in nodes for f in (split_cpe(m.get("criteria", "")) for m in n[0].get("cpeMatch", []))
            if f[2] == "h" and f[3].lower() in vendors}


def evaluate(configurations: list[dict], identities: list[Identity],
             known_hardware: set[str] | None = None) -> MatchResult:
    """Decide whether a CVE's configurations apply to an asset's identities.

    Missing information never rules a CVE out. A CVE that lists platforms is only excluded when
    the asset's hardware is known, NVD uses that hardware name elsewhere (``known_hardware``: the
    hardware names seen across the asset's candidate CVEs), and the CVE lists platforms of the
    same vendor. Otherwise the finding is kept as "Platform unverified".
    """
    hw = [i for i in identities if i.part == "h"]
    if known_hardware is not None:
        hw = [i for i in hw if any(k == i.key or k.startswith(i.key + "_") for k in known_hardware)]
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
            elif hw and (vendors := {i.vendor for i in hw} & _hardware_list_vendors([e for e in pf_nodes if not e[1]])) \
                    and not any(_family_covers(x, i.product) for x in _listed_hardware([e for e in pf_nodes if not e[1]], vendors)
                                for i in hw):
                continue  # asset hardware is known and is not in the CVE's list of that vendor's hardware
            else:
                conf = PLATFORM_UNVERIFIED
        else:
            if not any(ok for _, ok, _, _ in evaluated) or not hits:
                continue
            conf = VERSION_UNKNOWN if unknown else CONFIRMED
        if conf == CONFIRMED and _narrowed(hits):
            conf = PLATFORM_UNVERIFIED  # criterion names an edition / target platform we do not record
        res = MatchResult(True, conf, sorted(set(hits)))
        if best is None or CONFIDENCE_RANK[conf] < CONFIDENCE_RANK[best.confidence]:
            best = res
    return best or MatchResult(False)
