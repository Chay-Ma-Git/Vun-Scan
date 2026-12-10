"""Product catalog = built-in presets + products your team adds from the UI."""
from __future__ import annotations

import json
import re

from . import db as dbm, presets


def all_products(database: dbm.Database) -> list[dict]:
    out = [dict(p, builtin=True) for p in presets.PRESETS]
    with database.connect() as c:
        for r in c.execute("SELECT * FROM products ORDER BY label"):
            out.append({"key": r["key"], "label": r["label"], "category": r["category"], "vendor": r["vendor"],
                        "match": r["match"], "identifiers": json.loads(r["identifiers"]),
                        "keywords": json.loads(r["keywords"]), "version_hint": r["version_hint"],
                        "builtin": False, "created_by": r["created_by"], "id": r["id"]})
    return out


def find(database: dbm.Database, key: str) -> dict | None:
    return next((p for p in all_products(database) if p["key"] == key), None)


def guess(database: dbm.Database, vendor: str, model: str, products: list[dict] | None = None) -> dict | None:
    """products: pass catalog.all_products() once when guessing for many rows (an import)."""
    text = f"{vendor} {model}".lower()
    # custom products first: the team's own definitions win
    for p in sorted(products if products is not None else all_products(database), key=lambda p: p["builtin"]):
        try:
            if p.get("match") and re.search(p["match"], text):
                return p
        except re.error:  # a stored pattern from an older version that does not compile: skip it
            continue
    return None


def slug(label: str) -> str:
    return "custom-" + re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40]
