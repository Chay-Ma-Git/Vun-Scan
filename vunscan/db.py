"""SQLite storage. One file, no server - easy to back up on Windows."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Compute',
    vendor TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    version TEXT NOT NULL DEFAULT '',
    version_update TEXT NOT NULL DEFAULT '',
    build TEXT NOT NULL DEFAULT '',
    quantity INTEGER NOT NULL DEFAULT 1,
    location TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    warranty_end TEXT,
    eol_date TEXT,
    notes TEXT NOT NULL DEFAULT '',
    identifiers TEXT NOT NULL DEFAULT '[]',
    keywords TEXT NOT NULL DEFAULT '[]',
    preset TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cves (
    id TEXT PRIMARY KEY,
    published TEXT,
    last_modified TEXT,
    vuln_status TEXT,
    description TEXT,
    cvss_score REAL,
    severity TEXT,
    vector TEXT,
    cwe TEXT,
    configurations TEXT NOT NULL DEFAULT '[]',
    refs TEXT NOT NULL DEFAULT '[]',
    kev INTEGER NOT NULL DEFAULT 0,
    kev_added TEXT,
    kev_due TEXT,
    kev_ransomware TEXT,
    kev_action TEXT,
    epss REAL,
    epss_percentile REAL
);
CREATE TABLE IF NOT EXISTS cve_products (
    product_key TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    PRIMARY KEY (product_key, cve_id)
);
CREATE TABLE IF NOT EXISTS sync_state (
    query_key TEXT PRIMARY KEY,
    last_sync TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL,
    confidence TEXT NOT NULL,
    matched TEXT NOT NULL DEFAULT '',
    fixed_in TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    status_note TEXT NOT NULL DEFAULT '',
    status_by TEXT NOT NULL DEFAULT '',
    status_at TEXT,
    owner TEXT NOT NULL DEFAULT '',
    ticket TEXT NOT NULL DEFAULT '',
    accepted_until TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    due_date TEXT,
    notified INTEGER NOT NULL DEFAULT 0,
    UNIQUE (asset_id, cve_id)
);
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    trigger TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    cves_fetched INTEGER NOT NULL DEFAULT 0,
    new_findings INTEGER NOT NULL DEFAULT 0,
    closed_findings INTEGER NOT NULL DEFAULT 0,
    open_findings INTEGER NOT NULL DEFAULT 0,
    emailed INTEGER NOT NULL DEFAULT 0,
    log TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY,
    key TEXT UNIQUE NOT NULL,
    label TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Other',
    vendor TEXT NOT NULL DEFAULT '',
    match TEXT NOT NULL DEFAULT '',
    identifiers TEXT NOT NULL DEFAULT '[]',
    keywords TEXT NOT NULL DEFAULT '[]',
    version_hint TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT UNIQUE NOT NULL,
    vendor TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_ok TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS advisories (
    id INTEGER PRIMARY KEY,
    feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
    guid TEXT NOT NULL,
    title TEXT NOT NULL,
    link TEXT NOT NULL DEFAULT '',
    published TEXT,
    summary TEXT NOT NULL DEFAULT '',
    cves TEXT NOT NULL DEFAULT '',
    asset_ids TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    notified INTEGER NOT NULL DEFAULT 0,
    dismissed INTEGER NOT NULL DEFAULT 0,
    UNIQUE (feed_id, guid)
);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve_id);
CREATE INDEX IF NOT EXISTS idx_history_finding ON history(finding_id);
-- CVEs newly added to CISA KEV that nobody has been emailed about yet (survives a scan that fails later)
CREATE TABLE IF NOT EXISTS kev_pending (cve_id TEXT PRIMARY KEY);
CREATE INDEX IF NOT EXISTS idx_cve_products_cve ON cve_products(cve_id);
-- sign-in accounts (see accounts.py); reset from the server with `vunscan.cmd user reset-password`
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    role TEXT NOT NULL DEFAULT 'viewer',
    pw_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    pw_changed_at TEXT,
    last_login TEXT
);
"""


# Official, free, no-login advisory feeds. Vendors without a feed (Dell, Broadcom/VMware,
# NVIDIA, Nasuni) are covered through NVD; see README "Advisory feeds".
DEFAULT_FEEDS = [
    ("Cisco Security Advisories", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "cisco"),
]


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def today() -> str:
    return datetime.now().date().isoformat()


# (table, column, definition): added to databases created by an older version.
MIGRATIONS = [
    ("scans", "warnings", "TEXT NOT NULL DEFAULT ''"),   # optional sources that could not be read (scan still ok)
    ("assets", "verified_at", "TEXT"),                    # when someone last confirmed the version is current
    ("findings", "resolved_from", "TEXT"),                # status before the scanner closed it, restored if it returns
    ("cves", "fetched_at", "TEXT"),                       # when NVD's record was last fetched (refresh of open findings)
    ("users", "logout_at", "INTEGER NOT NULL DEFAULT 0"),  # Sign Out: cookies issued before this stop working
    ("cves", "kev_checked", "INTEGER NOT NULL DEFAULT 0"),  # 1 once a KEV download has been compared with it
]


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as c:
            c.executescript(SCHEMA)
            # The web and scan tasks can open an older database at the same moment: one migrates, the
            # other waits for it and then finds nothing left to do.
            c.execute("BEGIN IMMEDIATE")
            for table, column, ddl in MIGRATIONS:   # columns added after the first release
                if column not in {r[1] for r in c.execute(f"PRAGMA table_info({table})")}:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
                    if (table, column) == ("assets", "verified_at"):   # until now, the last edit is the best guess
                        c.execute("UPDATE assets SET verified_at = updated_at")
            # An edit, quick add or import is someone confirming the asset's details: that's "last checked".
            # (execute, not executescript: executescript would commit and end the transaction above)
            c.execute("""CREATE TRIGGER IF NOT EXISTS assets_checked_insert AFTER INSERT ON assets
                         WHEN NEW.verified_at IS NULL
                         BEGIN UPDATE assets SET verified_at = NEW.updated_at WHERE id = NEW.id; END""")
            c.execute("""CREATE TRIGGER IF NOT EXISTS assets_checked_update AFTER UPDATE OF updated_at ON assets
                         BEGIN UPDATE assets SET verified_at = NEW.updated_at WHERE id = NEW.id; END""")
            # One-time data upgrades, numbered with SQLite's user_version.
            version = c.execute("PRAGMA user_version").fetchone()[0]
            if version < 1:   # presets gained watch keywords (NVD stopped analysing every CVE in 2026)
                from .presets import BY_KEY
                for a in c.execute("SELECT id, preset, keywords FROM assets WHERE preset IN ('cisco-mds','vmware-esxi','vmware-vcenter')").fetchall():
                    have = loads(a["keywords"])
                    add = [k for k in BY_KEY[a["preset"]]["keywords"] if k.lower() not in {h.lower() for h in have}]
                    if add:
                        c.execute("UPDATE assets SET keywords=? WHERE id=?", (json.dumps(have + add), a["id"]))
                c.execute("PRAGMA user_version = 1")
            if version < 2:   # the default feeds, once: a team that deletes them does not get them back
                if not c.execute("SELECT 1 FROM feeds LIMIT 1").fetchone():
                    for name, url, vendor in DEFAULT_FEEDS:
                        c.execute("INSERT INTO feeds (name, url, vendor, created_by, created_at) VALUES (?,?,?,?,?)",
                                  (name, url, vendor, "default", now()))
                c.execute("PRAGMA user_version = 2")
            if version < 3:   # roles: editor became admin (operator is new), so nobody loses access on upgrade
                c.execute("UPDATE users SET role='admin' WHERE role='editor'")
                c.execute("PRAGMA user_version = 3")
            if version < 4:   # the team's own categories: an asset with a known product takes that product's,
                from .presets import BY_KEY            # the rest the nearest new name ("Compute" -> rack servers)
                from .statuses import LEGACY_CATEGORIES
                marks = ",".join("?" * len(LEGACY_CATEGORIES))
                for a in c.execute(f"SELECT id, preset, category FROM assets WHERE category IN ({marks})",
                                   list(LEGACY_CATEGORIES)).fetchall():
                    new = BY_KEY[a["preset"]]["category"] if a["preset"] in BY_KEY else LEGACY_CATEGORIES[a["category"]]
                    c.execute("UPDATE assets SET category=? WHERE id=?", (new, a["id"]))
                for old, new in LEGACY_CATEGORIES.items():
                    c.execute("UPDATE products SET category=? WHERE category=?", (new, old))
                c.execute("PRAGMA user_version = 4")
            if version < 5:   # presets checked against NVD's full data: drop names NVD never uses, add missing ones
                from .presets import BY_KEY, expand
                dead = {"o:dell:unity_operating_environment", "o:emc:unity_operating_environment",
                        "a:cisco:intersight_managed_mode", "h:hp:integrated_lights-out_5"}
                for a in c.execute("SELECT id, preset, model, version, version_update, identifiers, keywords FROM assets "
                                   "WHERE preset != ''").fetchall():
                    p = BY_KEY.get(a["preset"])
                    if not p:
                        continue
                    idents = [i for i in loads(a["identifiers"]) if i.split("@")[0] not in dead]
                    have = {i.split("@")[0] for i in idents}
                    idents += [i for i in expand(p, a["model"], "", "")   # no version: they follow the asset's
                               if i.split("@")[0] not in have]
                    kws = loads(a["keywords"])
                    kws += [k for k in p["keywords"] if k.lower() not in {h.lower() for h in kws}]
                    c.execute("UPDATE assets SET identifiers=?, keywords=? WHERE id=?",
                              (json.dumps(idents), json.dumps(kws), a["id"]))
                c.execute("PRAGMA user_version = 5")
            if version < 6:   # an earlier v5 upgrade wrote the version of the day into the names it added
                # ("...@6.10"): such a name never follows a later version change. The names v5 added are the
                # preset's, so a pinned preset name goes back to unpinned, whatever version it was pinned to
                # (the asset may have been upgraded since). Other pins are the team's own and stay.
                from .presets import BY_KEY, expand
                for a in c.execute("SELECT id, preset, model, identifiers FROM assets WHERE preset != ''").fetchall():
                    if a["preset"] not in BY_KEY:
                        continue
                    names = {i.split("@")[0] for i in expand(BY_KEY[a["preset"]], a["model"], "", "")}
                    idents = loads(a["identifiers"])
                    plain = {i for i in idents if "@" not in i}
                    # A pinned name next to the same name unpinned is the team's own second version: keep it.
                    fixed = [i.split("@")[0] if "@" in i and i.split("@")[0] in names and i.split("@")[0] not in plain
                             else i for i in idents]
                    fixed = list(dict.fromkeys(fixed))
                    if fixed != idents:
                        c.execute("UPDATE assets SET identifiers=? WHERE id=?", (json.dumps(fixed), a["id"]))
                c.execute("PRAGMA user_version = 6")

    def backup(self, dest_dir: Path, keep: int = 14) -> Path:
        """A consistent copy of the database, taken with SQLite's online backup API, so it is safe while
        the web UI or a scan is writing (a plain file copy of a WAL database can miss recent changes).
        Keeps the newest `keep` copies in dest_dir and deletes older ones."""
        dest_dir = Path(dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        target = dest_dir / f"vunscan-{stamp}.db"
        tmp = target.with_suffix(".tmp")
        src = sqlite3.connect(self.path, timeout=30)
        try:
            dst = sqlite3.connect(tmp)
            try:
                src.backup(dst)
                if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise RuntimeError("the backup copy failed its integrity check")
            finally:
                dst.close()
        finally:
            src.close()
        tmp.replace(target)   # only complete, checked copies get the .db name
        for old in sorted(dest_dir.glob("vunscan-*.db"))[:-keep] if keep > 0 else []:
            old.unlink()
        return target

    def end_stopped_scans(self) -> int:
        """Marks scans that never finished as failed. Only for when no scan can be running (the installer
        calls it after stopping both tasks): otherwise Scan Now stays blocked until the stuck-scan timeout."""
        with self.connect() as c:
            return c.execute("""UPDATE scans SET finished_at=?, status='failed',
                                log=log || ? WHERE finished_at IS NULL""",
                             (now(), "\nStopped before it finished (the scheduled tasks were stopped, "
                                     "e.g. for an upgrade).")).rowcount

    def backed_up_today(self, dest_dir: Path) -> bool:
        return any(Path(dest_dir).glob(f"vunscan-{datetime.now():%Y%m%d}-*.db"))

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def runtime() -> dict:
    """Python, SQLite and OpenSSL as this process runs them, and whether the SQLite is one with the
    WAL-reset fix (a rare corruption with two processes writing one WAL database, as the web and scan
    tasks do; SQLite 3.7.0 to 3.51.2, fixed in 3.51.3 and the 3.50.7 / 3.44.6 patch releases)."""
    import ssl
    import sys
    v = sqlite3.sqlite_version_info
    fixed = v >= (3, 51, 3) or (3, 50, 7) <= v < (3, 51) or (3, 44, 6) <= v < (3, 45)
    warning = "" if fixed else (
        f"SQLite {sqlite3.sqlite_version} (inside Python {sys.version.split()[0]}) has the WAL-reset bug, which "
        "can corrupt the database in rare cases. Install the latest Python 3 from python.org (for all users), "
        "then re-run the installer: it rebuilds VunScan's environment on the new Python.")
    return {"python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version, "openssl": ssl.OPENSSL_VERSION,
            "warning": warning}


def chunks(seq, size: int = 500):
    """Pieces of a list small enough for one "IN (?,?,...)" (SQLite allows 32766 values per statement)."""
    seq = list(seq)
    return [seq[i:i + size] for i in range(0, len(seq), size)]


def loads(value, default=None):
    try:
        return json.loads(value) if value else (default if default is not None else [])
    except (TypeError, ValueError):
        return default if default is not None else []
