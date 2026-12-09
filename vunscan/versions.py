"""Tolerant version comparison for vendor firmware strings.

Handles forms such as ``9.4(2a)`` (Cisco NX-OS), ``4.3(2.240002)`` (Cisco IMC),
``3.6.0.2`` (PowerStoreOS), ``10.0.17763.6893`` (Windows) and ``8.0 update 3e``.
"""
from __future__ import annotations

import re
from functools import cmp_to_key

_TOKEN = re.compile(r"\d+|[a-z]+")
_FILLER = {"update", "build", "release", "version", "v", "u"}
_PRE = {"alpha": -3, "beta": -2, "pre": -1, "rc": -1}


def unescape(value: str) -> str:
    """Remove CPE backslash escapes: ``9.3\\(5\\)`` -> ``9.3(5)``."""
    return re.sub(r"\\(.)", r"\1", value or "")


def tokens(value: str) -> list[tuple[int, object]]:
    out: list[tuple[int, object]] = []
    for tok in _TOKEN.findall(unescape(value).lower()):
        if tok.isdigit():
            out.append((1, int(tok)))
        elif tok in _FILLER:
            continue
        elif tok in _PRE:
            out.append((-1, _PRE[tok]))
        else:
            out.append((0, tok))
    return out


def compare(a: str, b: str) -> int:
    ta, tb = tokens(a), tokens(b)
    for x, y in zip(ta, tb):
        if x != y:
            if x[0] != y[0]:
                return -1 if x[0] < y[0] else 1
            return -1 if x[1] < y[1] else 1
    # One ran out: the rest of the longer one decides (1.0 == 1.0.0, 2.0rc1 < 2.0, 9.4(2a) > 9.4(2)).
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    for tok in longer[min(len(ta), len(tb)):]:
        if tok == (1, 0):
            continue
        return -sign if tok[0] == -1 else sign
    return 0


def usable(value: str | None) -> bool:
    """Can this be compared at all? Every real firmware version has a digit; "unknown", "n/a",
    "TBD" or "latest" typed into a version field do not, and must count as no version."""
    return bool(value) and any(c.isdigit() for c in unescape(value))


def equal(a: str, b: str) -> bool:
    return compare(a, b) == 0


sort_key = cmp_to_key(compare)


def in_range(version: str, *, start_incl=None, start_excl=None, end_incl=None, end_excl=None) -> bool:
    if start_incl and compare(version, start_incl) < 0:
        return False
    if start_excl and compare(version, start_excl) <= 0:
        return False
    if end_incl and compare(version, end_incl) > 0:
        return False
    if end_excl and compare(version, end_excl) >= 0:
        return False
    return True
