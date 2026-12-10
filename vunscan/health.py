"""One answer to "is VunScan working?", used by /healthz (for Site24x7 or any monitor) and by the sidebar.

/healthz returns HTTP 200 only when everything below is fine, otherwise 503 with problem codes. Monitors
alert on the status code; the word VUNSCAN_OK in the body is there for keyword checks too.
If the web service itself is down, the monitor gets no answer at all, which it treats as down.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from . import db as dbm

STALE_HOURS = 26          # scans run at least daily; a day plus slack without success means something stopped
STUCK_HOURS = 5           # the scan task is killed after 4 hours
CERT_DAYS = 30            # warn this long before the HTTPS certificate expires

MESSAGES = {
    "database_unavailable": "The database cannot be read.",
    "never_scanned": "No scan has run yet.",
    "last_scan_failed": "The last scan failed.",
    "scan_overdue": f"No successful scan in the last {STALE_HOURS} hours: check what runs the scans (the \"VunScan Scan\" scheduled task on Windows, or the scheduled job in a container).",
    "scan_stuck": f"A scan has been running for more than {STUCK_HOURS} hours.",
    "email_failing": "The last scan worked but its email could not be sent: check the mail relay in Settings.",
    "backup_missing": f"No database backup in the last {STALE_HOURS + STUCK_HOURS} hours: run \"vunscan backup\" (vunscan.cmd on Windows) to see why.",
    "source_failing": "An optional source (advisory feed, Cisco, KEV, EPSS, OSV) failed on each of the last 3 scans: see the warnings on the Scans page.",
    "cert_expiring": f"The HTTPS certificate expires within {CERT_DAYS} days: renew it and restart VunScan.",
}

# Short labels for the sidebar: (tone, words). Every code above has one.
LABELS = {'database_unavailable': ('bad', 'Database error'), 'last_scan_failed': ('bad', 'Last scan failed'), 'scan_stuck': ('bad', 'Scan stuck'), 'email_failing': ('bad', 'Email failing'), 'scan_overdue': ('warn', 'Scan overdue'), 'never_scanned': ('warn', 'No scan yet'), 'backup_missing': ('warn', 'No recent backup'), 'source_failing': ('warn', 'A source keeps failing'), 'cert_expiring': ('warn', 'Certificate expiring')}

# Worth a person's attention, but not a reason for a monitor to page anyone: shown in the app, not /healthz.
NOTES = {
    "email_off": "Email is not set up, so nobody is told about new findings or failed scans.",
    "last_scan_warnings": "The last scan finished, but some sources could not be updated: see the Scans page.",
}
NOTE_LABELS = {'email_off': 'Email not set up', 'last_scan_warnings': 'Scan had warnings'}


def check(database: dbm.Database, now: datetime | None = None, backup_dir: Path | None = None,
          cert_days: int | None = None, email_on: bool | None = None) -> dict:
    """backup_dir: where daily backups go (checked once a scan has succeeded); cert_days: days the HTTPS
    certificate has left, worked out once when the server starts."""
    now = now or datetime.now().astimezone()
    problems: list[str] = []
    last = last_ok = None
    try:
        with database.connect() as c:
            last = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            last_ok = c.execute("SELECT finished_at FROM scans WHERE status LIKE 'ok%' AND finished_at IS NOT NULL "
                                "ORDER BY id DESC LIMIT 1").fetchone()
            recent = c.execute("SELECT warnings FROM scans WHERE status LIKE 'ok%' ORDER BY id DESC LIMIT 3").fetchall()
    except Exception:  # noqa: BLE001 - any failure to read means "not working"
        problems.append("database_unavailable")
    if not problems:
        if last is None:
            problems.append("never_scanned")
        else:
            # Unfinished = no finished_at, whatever the status says: a scan stays unfinished (holding the scan
            # lock) while its email goes out, with its status already set, and can stop right there.
            finished = [r for r in (last,) if r["finished_at"]]
            if not finished and datetime.fromisoformat(last["started_at"]) < now - timedelta(hours=STUCK_HOURS):
                problems.append("scan_stuck")
            if finished and last["status"] == "failed":
                problems.append("last_scan_failed")
            if finished and last["status"] == "ok_email_failed":
                problems.append("email_failing")
            if not last_ok or datetime.fromisoformat(last_ok[0]) < now - timedelta(hours=STALE_HOURS):
                problems.append("scan_overdue")
            # One bad scan is noise; the same source failing three scans in a row is not. Three different
            # sources each failing once (a timeout here and there) is still noise.
            if len(recent) == 3 and set.intersection(*(failing_sources(r[0]) for r in recent)):
                problems.append("source_failing")
            if backup_dir is not None and last_ok and not _recent_backup(backup_dir, now):
                problems.append("backup_missing")
    if cert_days is not None and cert_days < CERT_DAYS:
        problems.append("cert_expiring")
    notes: list[str] = []
    if email_on is False:
        notes.append("email_off")
    if last is not None and last["finished_at"] and str(last["status"]).startswith("ok") and (last["warnings"] or "").strip():
        notes.append("last_scan_warnings")
    return {
        "notes": notes,
        "labels": [LABELS.get(p, ("warn", "Needs attention")) for p in problems],
        "note_labels": [NOTE_LABELS.get(n, "Needs attention") for n in notes],
        "note_messages": [NOTES[n] for n in notes],
        "ok": not problems,
        "problems": problems,
        "messages": [MESSAGES[p] for p in problems],
        "last_scan": dict(last) if last else None,
        "last_success": last_ok[0] if last_ok else None,
    }


def failing_sources(warnings: str | None) -> set[str]:
    """Which source each warning line is about: the text up to the first "(" or ":" ("Advisory feed
    'Dell'", "Cisco openVuln could not check 'MDS'", "CISA KEV catalog ...")."""
    out = set()
    for line in (warnings or "").splitlines():
        line = line.strip()
        if not line:
            continue
        for name in ("CISA KEV", "EPSS", "OSV", "Cisco openVuln"):
            if name in line.split("(")[0]:
                out.add(name)
                break
        else:
            out.add(line.split("(")[0].split(":")[0].strip())
    return out


def _recent_backup(backup_dir: Path, now: datetime) -> bool:
    # The day's backup is written after its first scan, which may take up to the 4-hour limit: a backup
    # 26 hours old is normal while that scan runs. Missing for more than a day plus that is not.
    cutoff = (now - timedelta(hours=STALE_HOURS + STUCK_HOURS)).timestamp()
    try:
        return any(p.stat().st_mtime >= cutoff for p in Path(backup_dir).glob("vunscan-*.db"))
    except OSError:
        return False
