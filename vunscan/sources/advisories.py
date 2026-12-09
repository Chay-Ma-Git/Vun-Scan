"""Vendor advisory feeds (RSS 2.0 / Atom). Items that mention a product in the inventory
become 'advisories' - an early warning that often arrives before NVD has analysed the CVE."""
from __future__ import annotations

import html
import json
import re

import xml.etree.ElementTree as ET

import defusedxml.ElementTree as DET
from defusedxml import DefusedXmlException

from ..security import safe_url

from .. import db as dbm

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
TAG_RE = re.compile(r"<[^>]+>")
MAX_BYTES = 8 * 1024 * 1024


def _text(el, *names) -> str:
    for n in names:
        found = el.find(n)
        if found is not None:
            text = "".join(found.itertext()).strip()   # Atom type="xhtml" keeps its text in child elements
            if text:
                return text
            if found.get("href"):
                return found.get("href")
    return ""


def parse(xml_bytes: bytes) -> list[dict]:
    if len(xml_bytes) > MAX_BYTES:
        raise ValueError("feed is larger than 8 MB")
    try:
        # defusedxml refuses DTDs, entities and external references in any encoding (UTF-16 included).
        root = DET.fromstring(xml_bytes, forbid_dtd=True)
    except (DefusedXmlException, ET.ParseError) as e:
        raise ValueError(f"not a readable RSS or Atom feed ({type(e).__name__})") from None
    atom = "{http://www.w3.org/2005/Atom}"
    rss1 = "{http://purl.org/rss/1.0/}"                                   # RSS 1.0 (RDF) feeds
    body = "{http://purl.org/rss/1.0/modules/content/}encoded"            # full text some RSS feeds add
    items = root.findall(".//item") or root.findall(f".//{rss1}item") or root.findall(f".//{atom}entry")
    if not items and root.tag not in ("rss", f"{atom}feed") and not root.tag.endswith("RDF"):
        raise ValueError("not an RSS or Atom feed")
    out = []
    for it in items:
        title = _text(it, "title", f"{atom}title", f"{rss1}title")
        link = _text(it, "link", f"{atom}link", f"{rss1}link")
        guid = _text(it, "guid", f"{atom}id") or link or title
        pub = _text(it, "pubDate", f"{atom}updated", f"{atom}published", "{http://purl.org/dc/elements/1.1/}date")
        raw = _text(it, "description", f"{atom}summary", f"{atom}content", f"{rss1}description")
        full = _text(it, body)
        raw = f"{raw} {full}" if full and full not in raw else raw
        summary = re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", raw))).strip()
        cves = sorted({c.upper() for c in CVE_RE.findall(f"{title} {raw}")})
        out.append({"guid": guid[:500], "title": html.unescape(title)[:400], "link": safe_url(link)[:1000],
                    "published": pub[:60], "summary": summary[:1200], "cves": cves})
    return out


def watch_terms(asset) -> list[str]:
    """Words that identify an asset in advisory titles: keywords, model, product names."""
    terms = {k.strip().lower() for k in dbm.loads(asset["keywords"]) if len(k.strip()) >= 3}
    if asset["model"] and len(asset["model"]) >= 4:
        terms.add(asset["model"].lower())
    for ident in dbm.loads(asset["identifiers"]):
        product = ident.split("@")[0].split("#")[0].split(":")
        if len(product) == 3:
            name = product[2].replace("_", " ")
            if len(name) >= 4:
                terms.add(name)
    return sorted(terms)


def vendors_of(asset) -> set[str]:
    out = {asset["vendor"].lower().split()[0]} if (asset["vendor"] or "").strip() else set()
    for ident in dbm.loads(asset["identifiers"]):
        bits = ident.split(":")
        if len(bits) >= 2:
            out.add(bits[1].lower())
    return out


def match_assets(item: dict, assets, feed_vendor: str) -> list[int]:
    text = f"{item['title']} {item['summary']}".lower()
    hits = []
    for a in assets:
        if feed_vendor and feed_vendor.lower() not in vendors_of(a):
            continue
        if any(re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", text) for t in watch_terms(a)):
            hits.append(a["id"])
    return hits


def store(conn, feed_id: int, items: list[dict], assets, feed_vendor: str) -> list[int]:
    """Insert unseen items. Returns ids of new advisories that matched at least one asset.
    Items already stored are matched again against today's inventory, so an asset added later still sees
    the advisories in the feed. One that only now matches is old news: shown, but not emailed."""
    new = []
    for it in items:
        ids = match_assets(it, assets, feed_vendor)
        old = conn.execute("SELECT id, asset_ids FROM advisories WHERE feed_id=? AND guid=?",
                           (feed_id, it["guid"])).fetchone()
        if old:
            if json.loads(old["asset_ids"]) != ids:
                conn.execute("UPDATE advisories SET asset_ids=?, notified=CASE WHEN asset_ids='[]' THEN 1 ELSE notified END "
                             "WHERE id=?", (json.dumps(ids), old["id"]))
            continue
        aid = conn.execute("""INSERT INTO advisories (feed_id, guid, title, link, published, summary, cves, asset_ids, first_seen)
                              VALUES (?,?,?,?,?,?,?,?,?)""",
                           (feed_id, it["guid"], it["title"], it["link"], it["published"], it["summary"],
                            ",".join(it["cves"]), json.dumps(ids), dbm.now())).lastrowid
        if ids:
            new.append(aid)
    return new
