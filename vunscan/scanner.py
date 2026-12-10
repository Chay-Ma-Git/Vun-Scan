"""The scan job: refresh feeds, match CVEs to inventory, update findings, notify.

A scan either completes or is marked FAILED. When a feed cannot be reached nothing is auto-closed, so
partial data never hides a finding. Findings are written one asset group at a time (so the web UI's saves
are never locked out for long): a scan that fails while matching may already have updated the groups before
the failure, and its failure email says how many.
"""
from __future__ import annotations

import json
import threading
import time
import traceback
from datetime import date, datetime, timedelta, timezone

from . import cpe, db as dbm, versions
from . import health, security, selfcheck
from .config import Config
from .security import redact_url
from .sources import cisco
from .sources.feeds import Feeds
from .statuses import HANDLED, OPEN, SEV_RANK

_lock = threading.Lock()
# Surest first: when NVD and a vendor both report a CVE, the surer of their two answers stands.
CONFIDENCE_RANK = {cpe.CONFIRMED: 0, cpe.PLATFORM_UNVERIFIED: 1, cpe.VERSION_UNKNOWN: 2, cpe.KEYWORD: 3}
STUCK_AFTER = timedelta(hours=health.STUCK_HOURS)   # a scan "running" longer than this crashed


class ScanError(RuntimeError):
    pass


def _cvss(cve: dict) -> tuple[float | None, str, str]:
    m = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = m.get(key) or []
        if not rows:
            continue
        row = next((r for r in rows if r.get("type") == "Primary"), rows[0])
        d = row.get("cvssData", {})
        sev = (d.get("baseSeverity") or row.get("baseSeverity") or "").upper()
        return d.get("baseScore"), sev or "NONE", d.get("vectorString", "")
    return None, "NONE", ""


def upsert_cve(conn, cve: dict) -> None:
    score, sev, vector = _cvss(cve)
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cwe = ",".join(sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                           if d.get("value", "").startswith("CWE-")}))
    refs = [{"url": r["url"], "tags": r.get("tags", [])} for r in cve.get("references", [])][:40]
    conn.execute(
        """INSERT INTO cves (id, published, last_modified, vuln_status, description, cvss_score, severity,
                             vector, cwe, configurations, refs, fetched_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(id) DO UPDATE SET published=excluded.published, last_modified=excluded.last_modified,
             vuln_status=excluded.vuln_status, description=excluded.description, cvss_score=excluded.cvss_score,
             severity=excluded.severity, vector=excluded.vector, cwe=excluded.cwe,
             configurations=excluded.configurations, refs=excluded.refs, fetched_at=excluded.fetched_at""",
        (cve["id"], cve.get("published"), cve.get("lastModified"), cve.get("vulnStatus"), desc, score, sev,
         vector, cwe, json.dumps(cve.get("configurations", [])), json.dumps(refs), dbm.now()),
    )


def fixed_in(configurations: list[dict], criteria: list[str], identities: list[cpe.Identity] = ()) -> str:
    """'Upgrade to' hint: versionEndExcluding of the matched ranges that contain the asset's version
    (so a 9.3 switch is told 9.3(10), not the 10.2 train's fix as well)."""
    fixes = set()
    for cfg in configurations:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                end = m.get("versionEndExcluding")
                if m.get("criteria") not in criteria or not end:
                    continue
                f = cpe.split_cpe(m["criteria"])
                vers = [i.version for i in identities
                        if i.vendor == f[3].lower() and cpe.same_product(f[4].lower(), i) and i.version]
                rng = {"start_incl": m.get("versionStartIncluding"), "start_excl": m.get("versionStartExcluding"),
                       "end_excl": end}
                if not vers or any(versions.in_range(v, **rng) for v in vers):
                    fixes.add(end.replace("\\", ""))
    return ", ".join(sorted(fixes, key=versions.sort_key))


def asset_identities(asset) -> list[cpe.Identity]:
    out = []
    for text in dbm.loads(asset["identifiers"]):
        try:
            ident = cpe.Identity.parse(text)
        except ValueError:
            continue
        if ident.part != "h" and not ident.version and asset["version"]:
            ident.version = asset["version"]
            upd = asset["version_update"] or ""
            # the version typed into the update field as well is not an update: it would hide every match
            ident.update = ident.update or ("" if upd == asset["version"] else upd)
        out.append(ident)
    return out


class Scanner:
    def __init__(self, cfg: Config, database: dbm.Database, feeds: Feeds | None = None):
        self.cfg = cfg
        self.db = database
        self.lines: list[str] = []
        self.assets_done = 0   # asset groups whose findings this scan has written (a failure email says so)
        self.warnings: list[str] = []   # optional sources that failed; the scan still counts as ok
        self.feeds = feeds or Feeds(cfg, log=self.log)
        self.cisco = cisco.OpenVuln(cfg, log=self.log)

    def warn(self, msg: str) -> None:
        msg = security.scrub(msg)
        self.warnings.append(msg)
        self.log(f"WARNING: {msg}")

    def log(self, msg: str) -> None:
        line = f"{datetime.now().strftime('%H:%M:%S')}  {security.scrub(msg)}"
        self.lines.append(line)
        print(line, flush=True)

    # ------------------------------------------------------------------
    def run(self, trigger: str = "manual", notify: bool = True) -> dict:
        if not _lock.acquire(blocking=False):
            raise ScanError("A scan is already running")
        try:
            return self._run(trigger, notify)
        finally:
            _lock.release()

    def _run(self, trigger: str, notify: bool) -> dict:
        # One statement, so it is atomic across processes ("Scan Now" in the web task vs the scheduled task).
        # A scan row left unfinished by a crash stops blocking after STUCK_AFTER.
        stale = (datetime.now(timezone.utc) - STUCK_AFTER).replace(microsecond=0).isoformat()
        with self.db.connect() as c:
            # A scan killed at the 4-hour limit never finished its row: it is over, say so.
            c.execute("UPDATE scans SET finished_at=?, status='failed', log=log || ? WHERE finished_at IS NULL "
                      "AND started_at <= ?", (dbm.now(), "\nStopped before it finished (killed or crashed).", stale))
            cur = c.execute("""INSERT INTO scans (started_at, trigger) SELECT ?, ?
                               WHERE NOT EXISTS (SELECT 1 FROM scans WHERE finished_at IS NULL AND started_at > ?)""",
                            (dbm.now(), trigger, stale))
            if not cur.rowcount:
                raise ScanError("A scan is already running")
            scan_id = cur.lastrowid
        result = {"scan_id": scan_id, "trigger": trigger, "status": "failed", "new": [], "closed": 0, "fetched": 0, "kev_new": [],
                  "advisories_new": [], "warnings": self.warnings}
        try:
            self.log(f"Scan #{scan_id} started ({trigger})")
            with self.db.connect() as c:
                if not c.execute("SELECT 1 FROM assets WHERE active=1 AND preset != ?", (selfcheck.PRESET_KEY,)).fetchone():
                    raise ScanError("Inventory is empty - add assets before scanning")
                if self.cfg.self_monitor:
                    selfcheck.ensure_asset(c)
                assets = [a for a in c.execute("SELECT * FROM assets WHERE active=1").fetchall()
                          if self.cfg.self_monitor or a["preset"] != selfcheck.PRESET_KEY]
            with self.db.connect() as c:   # "newly exploited" only for CVEs this database already knew
                known = {r[0] for r in c.execute("SELECT id FROM cves")}
            result["fetched"] = self._sync(assets)
            self._refresh_open()
            extra = self._self_packages(assets)
            for aid, found in self._cisco(assets).items():
                extra.setdefault(aid, {}).update(found)
            self._enrich(known)
            result["advisories_new"] = self._advisories(assets)
            new, closed = self._match(assets, extra)
            result["new"], result["closed"] = new, closed
            with self.db.connect() as c:
                result["kev_new"] = [r[0] for r in c.execute("SELECT cve_id FROM kev_pending ORDER BY cve_id")]
            result["status"] = "ok"
            self.log(f"Done: {len(new)} new, {closed} closed, {result['fetched']} CVE records refreshed")
        except Exception as e:  # noqa: BLE001 - every failure must be recorded
            self.log(f"SCAN FAILED: {e}")
            if not isinstance(e, ScanError):
                self.log(traceback.format_exc(limit=3))
            result["error"] = str(e)
            result["assets_done"] = self.assets_done
        # The row stays unfinished (so it keeps the scan lock) until the email is out: a second scan
        # starting meanwhile would email the same findings again.
        self._record(scan_id, result, finished=not notify)
        if notify:
            from . import notifier
            sent = reported = False
            try:
                sent = notifier.after_scan(self.cfg, self.db, result)
                reported = True                  # sent, or nothing to send / no email configured
            except notifier.PartlySent as e:     # the others got it: count it as reported, but say so
                sent = reported = True
                self._email_failed(result, e)
            except Exception as e:  # noqa: BLE001
                self._email_failed(result, e)
            try:
                if reported and result["kev_new"] and result["status"].startswith("ok"):
                    with self.db.connect() as c:   # newly exploited CVEs reported: not again next scan
                        c.executemany("DELETE FROM kev_pending WHERE cve_id=?", [(k,) for k in result["kev_new"]])
            finally:
                self._record(scan_id, result, finished=True, emailed=bool(sent))
        return result

    def _email_failed(self, result: dict, e: Exception) -> None:
        from .notifier import SentNotRecorded
        if isinstance(e, SentNotRecorded):   # it went out: not an email failure
            self.warn(f"Email: {e}")
            return
        self.log(f"Email failed: {e}")
        if result["status"] == "ok":
            result["status"] = "ok_email_failed"

    def _record(self, scan_id: int, result: dict, finished: bool, emailed: bool | None = None) -> None:
        # Retried: the scan row must be finished, or every later scan is refused for hours.
        for attempt in range(5):
            try:
                with self.db.connect() as c:
                    open_count = c.execute(
                        f"SELECT COUNT(*) FROM findings WHERE status IN ({','.join('?'*len(OPEN))})", OPEN).fetchone()[0]
                    c.execute("""UPDATE scans SET finished_at=?, status=?, cves_fetched=?, new_findings=?,
                                 closed_findings=?, open_findings=?, log=?, warnings=?, emailed=COALESCE(?, emailed)
                                 WHERE id=?""",
                              (dbm.now() if finished else None, result["status"], result["fetched"], len(result["new"]),
                               result["closed"], open_count, "\n".join(self.lines), "\n".join(self.warnings),
                               None if emailed is None else int(emailed), scan_id))
                return
            except Exception as e:  # noqa: BLE001 - e.g. "database is locked"
                self.log(f"Could not record the scan result yet ({e}); retrying")
                if attempt == 4:
                    raise
                time.sleep(5 * (attempt + 1))

    # ------------------------------------------------------------------
    def _sync(self, assets) -> int:
        products: set[str] = set()
        keywords: set[str] = set()
        for a in assets:
            products.update(i.key for i in asset_identities(a))
            keywords.update(k.strip() for k in dbm.loads(a["keywords"]) if k.strip())
        fetched = 0
        for key in sorted(products):
            fetched += self._sync_query(f"cpe:{key}", lambda since, k=key: self.feeds.cves_for_product(f"cpe:2.3:{k}", since), key)
        lookback = datetime.now(timezone.utc) - timedelta(days=self.cfg.keyword_lookback_days)
        for kw in sorted(keywords):
            fetched += self._sync_query(f"kw:{kw.lower()}", lambda since, k=kw: self.feeds.cves_for_keyword(k, since, "mod") if since else self.feeds.cves_for_keyword(k, lookback), f"kw:{kw.lower()}")
        return fetched

    def _sync_query(self, query_key: str, fetch, product_key: str) -> int:
        with self.db.connect() as c:
            row = c.execute("SELECT last_sync FROM sync_state WHERE query_key=?", (query_key,)).fetchone()
        since = datetime.fromisoformat(row["last_sync"]) - timedelta(hours=2) if row else None
        started = datetime.now(timezone.utc)
        self.log(f"Fetching {query_key} ({'changes since ' + since.date().isoformat() if since else 'full history'})")
        try:
            cves = fetch(since)
        except Exception as e:
            raise ScanError(f"Could not fetch {query_key} from NVD: {e}") from e
        with self.db.connect() as c:
            for cve in cves:
                upsert_cve(c, cve)
                c.execute("INSERT OR IGNORE INTO cve_products VALUES (?,?)", (product_key, cve["id"]))
            c.execute("INSERT INTO sync_state VALUES (?,?) ON CONFLICT(query_key) DO UPDATE SET last_sync=excluded.last_sync",
                      (query_key, started.isoformat()))
        self.log(f"  {len(cves)} records")
        return len(cves)

    REFRESH_DAYS = 7

    def _refresh_open(self) -> None:
        """Fetch again, by id, the NVD records behind open findings not fetched for REFRESH_DAYS. The product
        and keyword searches only return records that still name the product: a record NVD corrected (the
        product taken out of its configurations or its text) or rejected is never returned by them again, so
        without this its finding would stay open forever. A few per scan, oldest first."""
        limit = 100 if self.cfg.nvd_api_key else 15   # about 1.5 minutes either way, at NVD's rate limits
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.REFRESH_DAYS)).replace(microsecond=0).isoformat()
        with self.db.connect() as c:
            ids = [r[0] for r in c.execute(
                """SELECT DISTINCT f.cve_id FROM findings f JOIN cves ON cves.id = f.cve_id
                   WHERE f.status NOT IN ('resolved','not_affected') AND f.cve_id LIKE 'CVE-%'
                     AND cves.vuln_status NOT IN ('OSV', 'Cisco') AND COALESCE(cves.fetched_at, '') < ?
                   ORDER BY COALESCE(cves.fetched_at, '') LIMIT ?""", (cutoff, limit))]
        changed = 0
        for cid in ids:
            try:
                rec = self.feeds.cve_by_id(cid)
            except Exception as e:  # noqa: BLE001 - upkeep: the next scan tries again
                self.warn(f"NVD records of open findings could not be refreshed ({e}); the next scan tries again.")
                return
            with self.db.connect() as c:
                if rec:
                    old = c.execute("SELECT last_modified FROM cves WHERE id=?", (cid,)).fetchone()
                    changed += bool(old and old[0] != rec.get("lastModified"))
                    upsert_cve(c, rec)
                else:   # not in NVD (yet): don't ask again every scan
                    c.execute("UPDATE cves SET fetched_at=? WHERE id=?", (dbm.now(), cid))
        if ids:
            self.log(f"Refreshed {len(ids)} NVD records of open findings ({changed} changed)")

    def _advisories(self, assets) -> list[int]:
        from .sources import advisories as adv
        with self.db.connect() as c:
            feeds = c.execute("SELECT * FROM feeds WHERE enabled=1 ORDER BY id").fetchall()
        new: list[int] = []
        for f in feeds:
            if self.feeds.offline and not f["url"].startswith("file://"):
                self.log(f"Feed {f['name']}: skipped in offline mode")
                continue
            try:
                items = adv.parse(self.feeds.fetch_url(f["url"]))
            except Exception as e:  # noqa: BLE001 - a vendor feed is extra; NVD and KEV decide the findings
                with self.db.connect() as c:
                    c.execute("UPDATE feeds SET last_error=? WHERE id=?", (security.scrub(str(e))[:500], f["id"]))
                self.warn(f"Advisory feed '{f['name']}' ({redact_url(f['url'])}) could not be read: {e}")
                continue
            with self.db.connect() as c:
                ids = adv.store(c, f["id"], items, assets, f["vendor"])
                if f["last_ok"] is None and ids:  # first fetch = baseline, don't email history
                    for part in dbm.chunks(ids):
                        c.execute(f"UPDATE advisories SET notified=1 WHERE id IN ({','.join('?'*len(part))})", part)
                    ids = []
                c.execute("UPDATE feeds SET last_ok=?, last_error='' WHERE id=?", (dbm.now(), f["id"]))
            new += ids
            self.log(f"Feed {f['name']}: {len(items)} items, {len(ids)} new matching your inventory")
        return new

    def _enrich(self, known: set[str] | None = None) -> list[str]:
        kev_new: list[str] = []
        kev = None
        if self.cfg.use_kev:
            try:
                kev = self.feeds.kev()
            except Exception as e:  # noqa: BLE001 - enrichment: the KEV flags from earlier scans stay in place
                self.warn(f"CISA KEV catalog could not be downloaded ({e}); the known-exploited flags from the "
                          "last scan are kept.")
                kev = None
        if kev is not None:
            with self.db.connect() as c:
                was = {r[0] for r in c.execute("SELECT id FROM cves WHERE kev=1")}
                # A CVE stored while no KEV list could be read (download failed, KEV turned off) was never
                # compared: an old listing found for it now is not news, just as for a CVE new here.
                checked = {r[0] for r in c.execute("SELECT id FROM cves WHERE kev_checked=1")}
                for cid in [r[0] for r in c.execute("SELECT id FROM cves")]:
                    k = kev.get(cid)
                    if k:
                        c.execute("""UPDATE cves SET kev=1, kev_added=?, kev_due=?, kev_ransomware=?, kev_action=?
                                     WHERE id=?""", (k.get("dateAdded"), k.get("dueDate"),
                                                    k.get("knownRansomwareCampaignUse"), k.get("requiredAction"), cid))
                        # A CVE fetched for the first time (a new asset group, a new identifier) that CISA
                        # listed long ago is not newly exploited: it shows as exploited in its own finding.
                        # One CISA listed in the last two weeks is news, whether or not it is new here.
                        recent = (k.get("dateAdded") or "") >= (date.today() - timedelta(days=KEV_RECENT_DAYS)).isoformat()
                        if cid not in was and ((cid in checked and (known is None or cid in known)) or recent):
                            kev_new.append(cid)
                            c.execute("INSERT OR IGNORE INTO kev_pending VALUES (?)", (cid,))
                            # CISA's due date wins over the SLA date for findings that already exist
                            if (k.get("dueDate") or "") > date.today().isoformat():
                                c.execute("""UPDATE findings SET due_date=MIN(COALESCE(due_date, ?), ?)
                                             WHERE cve_id=? AND status NOT IN ('resolved','not_affected')""",
                                          (k["dueDate"], k["dueDate"], cid))
                c.execute("UPDATE cves SET kev_checked=1 WHERE kev_checked=0")
            self.log(f"CISA KEV: {len(kev)} known-exploited CVEs in catalog, {len(kev_new)} newly flagged")
        if self.cfg.use_epss:
            with self.db.connect() as c:
                # open findings only: the request count follows what is open, not everything ever found
                ids = [r[0] for r in c.execute("SELECT DISTINCT cve_id FROM findings "
                                               "WHERE status NOT IN ('resolved','not_affected')")]
            try:
                scores = self.feeds.epss(ids)
            except Exception as e:  # noqa: BLE001 - enrichment only: the scores from the last scan stay in place
                self.warn(f"EPSS scores could not be updated ({e}); the previous scores are kept.")
                scores = {}
            with self.db.connect() as c:
                for cid, (e, p) in scores.items():
                    c.execute("UPDATE cves SET epss=?, epss_percentile=? WHERE id=?", (e, p, cid))
        return kev_new

    def _self_packages(self, assets) -> dict[int, dict]:
        """VunScan's own Python packages vs OSV.dev -> extra matches for the managed self row."""
        me = next((a for a in assets if a["preset"] == selfcheck.PRESET_KEY), None)
        if me is None:
            return {}
        pkgs = selfcheck.packages()
        self.log(f"Checking VunScan's own {len(pkgs)} Python packages against OSV.dev")
        try:
            vulns = self.feeds.osv(pkgs)
        except Exception as e:  # noqa: BLE001 - this app's own packages must not stop the inventory scan
            self.warn(f"OSV.dev could not be reached to check VunScan's own packages ({e}); its earlier "
                      "findings are kept as they are.")
            with self.db.connect() as c:   # keep what OSV reported before (never closed on missing data)
                kept = {f["cve_id"]: (f["confidence"], f["matched"].split("\n"), f["fixed_in"])
                        for f in c.execute("SELECT * FROM findings WHERE asset_id=? AND status NOT IN "
                                           "('resolved','not_affected')", (me["id"],))}
            return {me["id"]: kept}
        wanted = {}
        with self.db.connect() as c:
            for name, version, vuln in vulns:
                cid, match = selfcheck.store_vuln(c, vuln, name, version)
                wanted[cid] = match
                # OSV often adds a CVE alias to a GHSA advisory later, and the finding's id moves to the CVE.
                # Carry the existing finding over (with its triage) instead of closing it and starting again.
                aliases = sorted({vuln.get("id", ""), *vuln.get("aliases", [])} - {cid, ""})
                if aliases and not c.execute("SELECT 1 FROM findings WHERE asset_id=? AND cve_id=?", (me["id"], cid)).fetchone():
                    old = c.execute(f"SELECT id, cve_id FROM findings WHERE asset_id=? AND cve_id IN ({','.join('?'*len(aliases))}) "
                                    "ORDER BY id LIMIT 1", (me["id"], *aliases)).fetchone()
                    if old:
                        c.execute("UPDATE findings SET cve_id=? WHERE id=?", (cid, old["id"]))
                        c.execute("INSERT INTO history (finding_id, at, actor, action, note) VALUES (?,?,?,?,?)",
                                  (old["id"], dbm.now(), "scanner", "Now tracked as " + cid, f"OSV lists {old['cve_id']} as {cid}"))
        self.log(f"  {len(wanted)} known vulnerabilities in VunScan's own packages")
        return {me["id"]: wanted}

    def _cisco(self, assets) -> dict[int, dict]:
        """Cisco's own affected-version answers (openVuln) -> extra confirmed matches.

        Optional: when Cisco cannot be reached the scan carries on with a warning, and findings
        that Cisco had reported are kept as they are (never closed on missing data)."""
        if not self.cisco.enabled:
            return {}
        out: dict[int, dict] = {}
        asked = 0
        stop = ""   # set when every further call would fail the same way (bad credentials)
        for a in assets:
            todo = cisco.queries(asset_identities(a))
            if not todo:
                continue
            found: dict[str, tuple[str, list[str], str]] = {}
            try:
                if stop:
                    raise cisco.CiscoError(stop)
                for os_type, version, platform in todo:
                    asked += 1
                    for adv in self.cisco.advisories(os_type, version, platform):
                        why = f"{CISCO_MARK}{adv['id']}: {os_type} {version}{' on ' + platform if platform else ''} is affected"
                        with self.db.connect() as c:
                            for cid in adv["cves"]:
                                store_cisco_cve(c, cid, adv)
                                _, crit, fix = found.get(cid, ("", [], ""))
                                fix = ", ".join(x for x in (fix, adv["first_fixed"]) if x)
                                # NX-OS, ASA, FTD and FXOS answers depend on the platform: asked without
                                # one (hardware not recorded), Cisco's answer may be for another platform.
                                unsure = os_type in cisco.PLATFORM_OS and not platform
                                found[cid] = (cpe.PLATFORM_UNVERIFIED if unsure else cpe.CONFIRMED, crit + [why], fix)
            except Exception as e:  # noqa: BLE001 - Cisco is an extra source; NVD and KEV decide the scan
                if not stop:
                    self.warn(f"Cisco openVuln could not check '{a['name']}': {e}")
                if isinstance(e, cisco.CiscoError) and e.final:
                    stop = str(e)
                with self.db.connect() as c:   # keep what Cisco reported before (but never reopen anything)
                    found = {f["cve_id"]: (f["confidence"], f["matched"].split("\n"), f["fixed_in"])
                             for f in c.execute("SELECT * FROM findings WHERE asset_id=? AND status NOT IN "
                                                "('resolved','not_affected')", (a["id"],))
                             if CISCO_MARK in f["matched"]}
            out[a["id"]] = found
        if asked:
            self.log(f"Cisco openVuln: {asked} version checks, {sum(len(v) for v in out.values())} affected CVE matches")
        return out

    def _due(self, c, cid: str, start: date) -> str:
        """Due date by severity SLA from `start`, or the CISA KEV deadline if that is sooner."""
        sev, kev_due = c.execute("SELECT severity, kev_due FROM cves WHERE id=?", (cid,)).fetchone()
        due = (start + timedelta(days=self.cfg.sla_days.get(sev or "NONE", 90))).isoformat()
        if kev_due and kev_due > date.today().isoformat():
            due = min(due, kev_due)
        return due

    @staticmethod
    def _auto_resolve(c, f, now: str, why: str, remember: bool = True) -> None:
        """Close a finding the scanner no longer sees. remember: if it comes back, the team's decision (risk
        accepted, mitigated, ...) is restored instead of starting over as new. Not after a version change: a
        decision about one firmware is not a decision about the next, so that comes back as new."""
        memo = None
        if remember:   # "risk_accepted@9.3(5)#": the decision, and the version it was made for
            a = c.execute("SELECT version, version_update FROM assets WHERE id=?", (f["asset_id"],)).fetchone()
            memo = f"{f['status']}@{a['version'] if a else ''}#{a['version_update'] if a else ''}"
        c.execute("UPDATE findings SET status='resolved', status_at=?, status_by='scanner', resolved_from=? WHERE id=?",
                  (now, memo, f["id"]))
        c.execute("INSERT INTO history (finding_id, at, actor, action, note) VALUES (?,?,?,?,?)",
                  (f["id"], now, "scanner", "Resolved automatically", why))

    def _match(self, assets, extra: dict[int, dict] | None = None) -> tuple[list[int], int]:
        extra = extra or {}
        now = dbm.now()
        new_ids: list[int] = []
        closed = 0
        held_since = time.monotonic()
        for n_done, a in enumerate(assets):
            self.assets_done = n_done
            if time.monotonic() - held_since > 0.25:
                # A waiting web save retries on its own back-off (up to 100 ms apart): without a pause it can miss
                # every gap between two asset transactions and time out after 30 seconds.
                time.sleep(0.15)
            held_since = time.monotonic()
            # One short transaction per asset group, not one for the whole match: the web UI's saves wait for
            # the scan's write lock, and a whole-inventory transaction can outlast their 30 seconds. IMMEDIATE:
            # the findings read below can't change before this asset's updates are written (no lost triage).
            with self.db.connect() as c:
                c.execute("BEGIN IMMEDIATE")
                if not c.execute("SELECT 1 FROM assets WHERE id=?", (a["id"],)).fetchone():
                    continue   # deleted in the web UI while this scan ran
                idents = asset_identities(a)
                keys = [i.key for i in idents] + [f"kw:{k.strip().lower()}" for k in dbm.loads(a["keywords"]) if k.strip()]
                unwatched = not keys and a["id"] not in extra   # nothing left to match: its findings close
                watching = {k.lower() for k in keys}
                keys = keys or ["-"]
                q = ",".join("?" * len(keys))
                rows = c.execute(f"""SELECT cves.*, GROUP_CONCAT(cp.product_key) AS pkeys FROM cves
                                     JOIN cve_products cp ON cp.cve_id = cves.id
                                     WHERE cp.product_key IN ({q}) AND cves.vuln_status != 'Rejected'
                                     GROUP BY cves.id""", keys).fetchall()
                wanted: dict[str, tuple[str, list[str], str]] = {}
                candidates = {r["id"]: r for r in rows}
                parsed = [(r, dbm.loads(r["configurations"])) for r in rows]
                known_hw = set().union(*(cpe.hardware_names(cf) for _, cf in parsed)) if parsed else set()
                for r, configs in parsed:
                    by_keyword = keyword_still_matches(c, r)
                    if configs:
                        res = cpe.evaluate(configs, idents, known_hw)
                        if res.matched:
                            wanted[r["id"]] = (res.confidence, res.criteria, fixed_in(configs, res.criteria, idents))
                        elif by_keyword and not cpe.mentions(configs, idents):
                            # NVD analysed it, but for products this asset does not name: NVD's data says
                            # nothing about this asset, so the keyword match stands (never a silent close).
                            wanted[r["id"]] = (cpe.KEYWORD, [], "")
                    elif by_keyword:
                        wanted[r["id"]] = (cpe.KEYWORD, [], "")
                for cid, (conf, crit, fix) in extra.get(a["id"], {}).items():
                    if cid in wanted:   # NVD and the vendor agree: keep both reasons, prefer the vendor's fix
                        nconf, ncrit, nfix = wanted[cid]
                        crit = ncrit + [x for x in crit if x not in ncrit]
                        fix = fix or nfix
                        conf = min(conf, nconf, key=CONFIDENCE_RANK.__getitem__)   # the surer of the two stands
                    wanted[cid] = (conf, crit, fix)
                existing = {f["cve_id"]: f for f in c.execute("SELECT * FROM findings WHERE asset_id=?", (a["id"],))}
                for cid, (conf, crit, fix) in wanted.items():
                    f = existing.get(cid)
                    if f is None:
                        due = self._due(c, cid, date.today())
                        fid = c.execute("""INSERT INTO findings (asset_id, cve_id, confidence, matched, fixed_in,
                                           first_seen, last_seen, due_date) VALUES (?,?,?,?,?,?,?,?)""",
                                        (a["id"], cid, conf, "\n".join(crit), fix, now, now, due)).lastrowid
                        c.execute("INSERT INTO history (finding_id, at, actor, action) VALUES (?,?,?,?)",
                                  (fid, now, "scanner", f"Detected ({cpe.CONFIDENCE_LABELS[conf]})"))
                        new_ids.append(fid)
                        continue
                    c.execute("UPDATE findings SET last_seen=?, confidence=?, matched=?, fixed_in=? WHERE id=?",
                              (now, conf, "\n".join(crit), fix, f["id"]))
                    memo = f["resolved_from"] or ""
                    prev, _, made_for = memo.partition("@")
                    same_version = not made_for or made_for == f"{a['version']}#{a['version_update']}"
                    if f["status"] == "resolved" and f["status_by"] == "scanner" and prev and same_version:
                        # The scanner closed it (group switched off, identifier removed, self-monitoring off) and
                        # it is back: the team's decision stands (risk acceptance, mitigation, owner).
                        c.execute("UPDATE findings SET status=?, status_at=?, resolved_from=NULL WHERE id=?",
                                  (prev, now, f["id"]))
                        c.execute("INSERT INTO history (finding_id, at, actor, action) VALUES (?,?,?,?)",
                                  (f["id"], now, "scanner", "Matches again - previous status restored"))
                    elif f["status"] == "resolved":
                        # a new clock from today: it was fixed, so it is not overdue the moment it comes back
                        # first_seen too: the due date is worked out from it on every later scan
                        c.execute("UPDATE findings SET status='new', status_at=?, status_by='scanner', notified=0, "
                                  "due_date=?, accepted_until=NULL, resolved_from=NULL, first_seen=? WHERE id=?",
                                  (now, self._due(c, cid, date.today()), now, f["id"]))
                        c.execute("INSERT INTO history (finding_id, at, actor, action) VALUES (?,?,?,?)",
                                  (f["id"], now, "scanner", "Reopened - matches again"))
                        new_ids.append(f["id"])
                    elif f["status"] != "not_affected":
                        # NVD scored it later (or CISA added it to KEV): the due date follows, it never moves out
                        due = self._due(c, cid, date.fromisoformat(f["first_seen"][:10]))
                        if not f["due_date"] or due < f["due_date"]:
                            c.execute("UPDATE findings SET due_date=? WHERE id=?", (due, f["id"]))
                for cid, f in existing.items():
                    if cid in wanted or f["status"] in ("resolved", "not_affected"):
                        continue
                    if unwatched:
                        self._auto_resolve(c, f, now, "The asset group no longer has product identifiers or keywords to watch.",
                                           remember=sources_removed(c, f, watching))
                    elif (st := c.execute("SELECT vuln_status FROM cves WHERE id=?", (cid,)).fetchone()) \
                            and st[0] == "Rejected":
                        self._auto_resolve(c, f, now, "NVD rejected this CVE record.", remember=False)
                    elif sources_removed(c, f, watching):
                        # The NVD identifiers that found it are no longer on this group. If one is put back and
                        # the finding matches again, the team's decision comes back with it.
                        self._auto_resolve(c, f, now, "The identifier or keyword that matched it was removed from the asset group.")
                    elif f["confidence"] == cpe.KEYWORD:
                        self._auto_resolve(c, f, now, "The keyword no longer matches: it was taken off the asset group, "
                                           "or NVD's description changed.", remember=False)
                    elif (cid in candidates and not dbm.loads(candidates[cid]["configurations"])) or \
                            (cid not in candidates and st and st[0] not in ("OSV", "Cisco")):
                        self._auto_resolve(c, f, now, "NVD's record no longer names this product.", remember=False)
                    elif cid in candidates and not cpe.mentions(dbm.loads(candidates[cid]["configurations"]), idents):
                        self._auto_resolve(c, f, now, "NVD's record no longer names this product.", remember=False)
                    else:
                        self._auto_resolve(c, f, now, "The current version no longer matches the affected ranges."
                                           + (f" If it matches again, it comes back as new: the earlier decision "
                                              f"({f['status'].replace('_', ' ')}) was for the earlier version."
                                              if f["status"] in HANDLED else ""), remember=False)
                    closed += 1
        with self.db.connect() as c:
            # asset groups switched off (decommissioned): their findings stop counting. If the group is switched
            # back on, the next scan reopens whatever still applies.
            for f in c.execute("""SELECT f.* FROM findings f JOIN assets a ON a.id = f.asset_id
                                  WHERE a.active = 0 AND f.status NOT IN ('resolved','not_affected')""").fetchall():
                self._auto_resolve(c, f, now, "The asset group was switched off.")
                closed += 1
            # self-monitoring turned off in config.toml: VunScan's own findings stop counting the same way
            if not self.cfg.self_monitor:
                for f in c.execute("""SELECT f.* FROM findings f JOIN assets a ON a.id = f.asset_id
                                      WHERE a.preset = ? AND f.status NOT IN ('resolved','not_affected')""",
                                   (selfcheck.PRESET_KEY,)).fetchall():
                    self._auto_resolve(c, f, now, "Self-monitoring is turned off (self_monitor in config.toml).")
                    closed += 1
            # risk acceptances that expired go back to review
            for f in c.execute("SELECT id FROM findings WHERE status='risk_accepted' AND accepted_until < ?",
                               (dbm.today(),)).fetchall():
                c.execute("UPDATE findings SET status='triage', status_at=?, status_by='scanner', accepted_until=NULL WHERE id=?",
                          (now, f["id"]))
                c.execute("INSERT INTO history (finding_id, at, actor, action) VALUES (?,?,?,?)",
                          (f["id"], now, "scanner", "Risk acceptance expired - back to review"))
        # EPSS for brand-new CVEs
        if self.cfg.use_epss and new_ids:
            with self.db.connect() as c:
                ids = sorted({r[0] for part in dbm.chunks(new_ids) for r in c.execute(
                    f"SELECT cve_id FROM findings WHERE id IN ({','.join('?'*len(part))})", part)})
            try:   # findings are already committed: a missing score is a warning, not a failed scan
                scores = self.feeds.epss(ids)
            except Exception as e:  # noqa: BLE001
                self.warn(f"No EPSS scores for the new CVEs this time ({e}); the next scan fills them in.")
                scores = {}
            with self.db.connect() as c:
                for cid, (e, p) in scores.items():
                    c.execute("UPDATE cves SET epss=?, epss_percentile=? WHERE id=?", (e, p, cid))
        return new_ids, closed


def keyword_still_matches(c, cve_row) -> bool:
    """A keyword link stands only while the CVE's current description still has the phrase. A record NVD
    reworded (the product name taken out) is not returned by the keyword search any more, so the link
    would otherwise stay forever: it is checked against the latest text whenever the record is updated."""
    desc = " ".join((cve_row["description"] or "").lower().split())
    ok = False
    for key in (cve_row["pkeys"] or "").split(","):
        if not key.startswith("kw:"):
            continue
        if " ".join(key[3:].split()) in desc:
            ok = True
        elif cve_row["vuln_status"] != "Cisco":   # a Cisco stand-in has Cisco's title, not NVD's text
            c.execute("DELETE FROM cve_products WHERE product_key=? AND cve_id=?", (key, cve_row["id"]))
    return ok


KEV_RECENT_DAYS = 14


def sources_removed(conn, f, watching: set[str]) -> bool:
    """True only when the finding was matched by NVD software identifiers alone and every one of them is off
    its asset group now. Then the team's decision is kept for when the identifier is put back. Anything less
    certain (a Cisco advisory, a hardware name, a keyword) counts as not removed: the finding then comes back
    as new, to be looked at again, rather than an old risk acceptance silently applying to something else."""
    products = []
    for line in (f["matched"] or "").split("\n"):
        if not line:
            continue
        p = cpe.split_cpe(line) if line.startswith("cpe:2.3:") else None
        if not p or p[2] not in ("o", "a"):
            return False
        products.append(f"{p[2]}:{p[3]}:{p[4]}".lower())
    return bool(products) and f["confidence"] != cpe.KEYWORD and not any(k in watching for k in products)


CISCO_MARK = "Cisco advisory "   # start of the "why it matched" line for openVuln matches


def store_cisco_cve(conn, cid: str, adv: dict) -> None:
    """A CVE Cisco reports may not be in NVD yet: keep a minimal record until NVD's arrives."""
    refs = json.dumps([{"url": adv["url"], "tags": ["Vendor Advisory"]}] if adv["url"] else [])
    conn.execute("""INSERT INTO cves (id, published, last_modified, vuln_status, description, cvss_score, severity, refs)
                    VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(id) DO UPDATE SET description=excluded.description, cvss_score=excluded.cvss_score,
                      severity=excluded.severity, refs=excluded.refs, last_modified=excluded.last_modified
                    WHERE cves.vuln_status='Cisco'""",
                 (cid, adv["published"], adv["updated"], "Cisco", adv["title"], adv["score"],
                  adv["severity"] or "NONE", refs))


def severity_ok(sev: str, minimum: str) -> bool:
    return SEV_RANK.get(sev or "NONE", 4) <= SEV_RANK.get(minimum, 3)
