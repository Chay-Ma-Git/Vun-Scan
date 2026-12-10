"""Email digests and failure alerts (SMTP to your internal relay)."""
from __future__ import annotations

import smtplib
from datetime import date, datetime, timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import cpe, db as dbm
from .config import Config
from .scanner import severity_ok
from .security import safe_url, tls_context
from .statuses import OPEN, SEV_RANK

_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                   autoescape=select_autoescape(["html"]))
_env.filters["safe_url"] = safe_url

CARDS, LISTED = 25, 500
UNSCORED_SENT = 2   # findings.notified: emailed while NVD had no score; emailed again once it has one


def unscored(severity) -> bool:
    """No severity at all (NVD's backlog, a keyword match): not the same as low. An OSV advisory or a
    Cisco advisory with a severity but no CVSS score is scored for this purpose."""
    return (severity or "NONE").upper() == "NONE"
SEV_COLORS = {"CRITICAL": "#B4123A", "HIGH": "#C2410C", "MEDIUM": "#A16207", "LOW": "#1D5FBF", "NONE": "#5B6472"}


def _digest_rows(database: dbm.Database, finding_ids: list[int]) -> list[dict]:
    if not finding_ids:
        return []
    with database.connect() as c:
        rows = [r for part in dbm.chunks(finding_ids) for r in c.execute(f"""SELECT f.id, f.cve_id, f.confidence, f.fixed_in, f.due_date, a.name AS asset, a.quantity,
                                    a.model, a.version, cves.severity, cves.cvss_score, cves.description, cves.kev,
                                    cves.epss
                             FROM findings f JOIN assets a ON a.id=f.asset_id JOIN cves ON cves.id=f.cve_id
                             WHERE f.id IN ({','.join('?' * len(part))})""", part)]
    grouped: dict[str, dict] = {}
    for r in rows:
        g = grouped.setdefault(r["cve_id"], {
            "cve": r["cve_id"], "severity": r["severity"] or "NONE", "score": r["cvss_score"], "kev": r["kev"],
            "label": "NOT SCORED" if unscored(r["severity"]) else r["severity"],
            "epss": r["epss"], "desc": (r["description"] or "")[:220] + ("..." if len(r["description"] or "") > 220 else ""),
            "fixed_in": r["fixed_in"], "fixes": [], "assets": [], "due": r["due_date"], "units": 0,
            "confidence": cpe.CONFIDENCE_LABELS.get(r["confidence"], r["confidence"]),
        })
        g["assets"].append(f"{r['asset']} ({r['version']})" if r["version"] else r["asset"])
        g["fixes"].append(r["fixed_in"] or "")
        g["units"] += r["quantity"]
        g["due"] = min(filter(None, (g["due"], r["due_date"])), default=None)   # the soonest, not the first row's
    for g in grouped.values():
        # One CVE, assets on different firmware trains: each may need a different fix. Then every asset
        # gets its own "-> fix", and there is no common "upgrade to" line that would be wrong for some.
        g["fix_varies"] = len(set(g["fixes"])) > 1
        if g["fix_varies"]:
            g["assets"] = [f"{a} -> {f or 'fix not known'}" for a, f in zip(g["assets"], g["fixes"])]
            g["fixed_in"] = ""
    return sorted(grouped.values(), key=lambda g: (not g["kev"], SEV_RANK.get(g["severity"], 4), -(g["score"] or 0)))


def _advisories(database: dbm.Database, ids: list[int]) -> list[dict]:
    if not ids:
        return []
    import json
    with database.connect() as c:
        names = {r["id"]: r["name"] for r in c.execute("SELECT id, name FROM assets")}
        rows = sorted((r for part in dbm.chunks(ids) for r in c.execute(
            f"""SELECT a.*, f.name feed FROM advisories a JOIN feeds f ON f.id=a.feed_id
                WHERE a.id IN ({','.join('?'*len(part))})""", part)), key=lambda r: -r["id"])
    return [{"title": r["title"], "link": r["link"], "feed": r["feed"], "cves": [x for x in r["cves"].split(",") if x],
             "assets": [names[i] for i in json.loads(r["asset_ids"]) if i in names]} for r in rows]


def render_digest(cfg: Config, database: dbm.Database, finding_ids: list[int], scan: dict | None = None,
                  advisory_ids: list[int] | None = None, relisted: int = 0) -> tuple[str, str, str]:
    """relisted: how many of finding_ids were emailed before and are here because CISA now lists them as
    exploited: they are not new, and the subject must not say so."""
    items = _digest_rows(database, finding_ids)
    advisories = _advisories(database, advisory_ids or [])
    counts = {s: sum(1 for i in items if i["severity"] == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    kev = sum(1 for i in items if i["kev"])
    unscored = sum(1 for i in items if i["label"] == "NOT SCORED")
    with database.connect() as c:
        open_total = c.execute(f"SELECT COUNT(*) FROM findings WHERE status IN ({','.join('?'*len(OPEN))})", OPEN).fetchone()[0]
        overdue = c.execute(f"SELECT COUNT(*) FROM findings WHERE status IN ({','.join('?'*len(OPEN))}) AND due_date < ?",
                            (*OPEN, dbm.today())).fetchone()[0]
        expiring = c.execute("SELECT COUNT(*) FROM findings WHERE status='risk_accepted' AND accepted_until <= ?",
                             ((date.today() + timedelta(days=14)).isoformat(),)).fetchone()[0]   # local date, like expiry
    n = len(items)
    fresh = max(0, n - relisted)
    if n and relisted and not fresh:
        subject = f"[KEV] {relisted} known vulnerabilit{'y' if relisted == 1 else 'ies'} now actively exploited"
    elif n and relisted:
        subject = (f"[KEV] {fresh} new vulnerabilit{'y' if fresh == 1 else 'ies'}, {relisted} more now actively "
                   "exploited")
    elif n:
        subject = f"{'[KEV] ' if kev else ''}{n} new vulnerabilit{'y' if n == 1 else 'ies'} in your inventory"
    elif advisories:
        subject = f"{len(advisories)} new vendor advisor{'y' if len(advisories) == 1 else 'ies'} for your inventory"
    else:
        subject = "No new vulnerabilities - scan summary"
    # The first CARDS in full; every other new CVE still gets a line (an email can be the only place
    # someone looks), up to LISTED, which only a first scan of a large inventory reaches.
    ctx = dict(cfg=cfg, items=items[:CARDS], rest=items[CARDS:LISTED], more=max(0, n - LISTED), counts=counts, unscored=unscored, kev=kev, n=n, open_total=open_total,
               overdue=overdue, expiring=expiring, colors=SEV_COLORS, subject=subject,
               when=datetime.now().astimezone().strftime("%A %d %B %Y, %H:%M %Z").strip(), scan=scan or {}, advisories=advisories,
               relisted=relisted)
    html = _env.get_template("email.html").render(**ctx)
    text = _env.get_template("email.txt").render(**ctx)
    return subject, html, text


def render_failure(cfg: Config, result: dict, log: str) -> tuple[str, str, str]:
    ctx = dict(cfg=cfg, error=result.get("error", "unknown error"), log=log[-4000:], scan=result,
               when=datetime.now().astimezone().strftime("%A %d %B %Y, %H:%M %Z").strip(), subject="Scan FAILED - vulnerability data not refreshed")
    return ctx["subject"], _env.get_template("email_failure.html").render(**ctx), (
        f"VunScan scan #{result.get('scan_id')} FAILED at {ctx['when']}.\n\nError: {ctx['error']}\n\n"
        + (f"{result['assets_done']} asset group(s) were already updated before it stopped; the others still show "
           f"the previous results." if result.get("assets_done") else "Findings were NOT updated.")
        + f" Open {cfg.base_url}/scans for details.\n\n{ctx['log']}")


def send(cfg: Config, subject: str, html: str, text: str, to: list[str] | None = None) -> None:
    to = to or cfg.mail_to
    if not cfg.smtp_host or not to:
        raise RuntimeError("Email is not configured (set [email] smtp_host and to in config.toml)")
    msg = EmailMessage()
    msg["Subject"] = f"{cfg.app_name}: {subject}"
    msg["From"] = cfg.mail_from
    msg["To"] = ", ".join(to)
    # Some relays add these and some don't; spam filters mark mail without them.
    msg["Date"] = formatdate(localtime=True)
    # "VunScan <vunscan@corp.local>": the domain of the address itself, without the closing ">"
    msg["Message-ID"] = make_msgid(domain=parseaddr(cfg.mail_from)[1].rpartition("@")[2] or None)
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    ctx = tls_context(cfg.ca_bundle)
    if cfg.smtp_ssl:
        server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, context=ctx, timeout=60)
    else:
        server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=60)
    with server:
        if cfg.smtp_starttls and not cfg.smtp_ssl:
            server.starttls(context=ctx)
        if cfg.smtp_user:
            if not (cfg.smtp_ssl or cfg.smtp_starttls):
                raise RuntimeError("Refusing to send the SMTP password unencrypted: turn on starttls (or ssl), "
                                   "or remove smtp_user for a relay that needs no sign-in")
            server.login(cfg.smtp_user, cfg.smtp_password)
        refused = server.send_message(msg)   # a relay can take the message for some recipients and refuse others
    if refused:
        raise PartlySent(sorted(refused), len(to))


class PartlySent(RuntimeError):
    def __init__(self, refused: list[str], total: int):
        self.refused = refused
        super().__init__(f"the mail relay refused {', '.join(refused)} ({len(refused)} of {total} recipients); "
                         "the others got it")


class SentNotRecorded(PartlySent):
    """The email went out, but marking its findings as emailed failed (the database stayed busy). It counts as
    sent: the scan must not say "email failed", and nothing is re-sent on purpose."""
    def __init__(self, error: Exception):
        self.refused = []
        RuntimeError.__init__(self, f"the email was sent, but recording that failed ({error}); "
                                    "its findings may be emailed once more")


def after_scan(cfg: Config, database: dbm.Database, result: dict) -> bool:
    if not cfg.smtp_host or not cfg.mail_to:
        return False
    if result["status"] != "ok":
        with database.connect() as c:
            log = c.execute("SELECT log FROM scans WHERE id=?", (result["scan_id"],)).fetchone()[0]
        send(cfg, *render_failure(cfg, result, log))
        return True
    with database.connect() as c:
        rows = c.execute(f"""SELECT f.id, f.notified, cves.severity, cves.cvss_score FROM findings f
                             JOIN cves ON cves.id=f.cve_id
                             WHERE f.notified IN (0, {UNSCORED_SENT}) AND f.status IN ({','.join('?'*len(OPEN))})""",
                         OPEN).fetchall()
        # Not scored yet (NVD's backlog, a keyword match, a Cisco stand-in): unknown is not "low". It is
        # emailed now, as "not scored" (waiting for a score that may never come would mean nobody hears of
        # it), and once more when NVD scores it at or above min_severity.
        ids = [r["id"] for r in rows if (r["notified"] == 0 and unscored(r["severity"]))
               or (not unscored(r["severity"]) and severity_ok(r["severity"], cfg.min_severity))]
        seen = set(ids)
        first = len(ids)
        for part in dbm.chunks(result.get("kev_new") or []):
            ids += [r[0] for r in c.execute(f"SELECT id FROM findings WHERE cve_id IN ({','.join('?'*len(part))}) "
                                            "AND status NOT IN ('resolved','not_affected')", part) if r[0] not in seen]
            seen = set(ids)
        adv_ids = [r[0] for r in c.execute("SELECT id FROM advisories WHERE notified=0 AND dismissed=0 AND asset_ids != '[]'")]
    if not ids and not adv_ids and cfg.send_when != "always":
        return False
    partly = None
    try:
        send(cfg, *render_digest(cfg, database, ids, result, adv_ids, relisted=len(ids) - first))
    except PartlySent as e:
        # Delivered to the others: count it as sent (or they get it again every scan), but report the failure.
        partly = e
    import sqlite3
    import time
    for attempt in range(5):   # the email is out: recording it must not give up on one busy moment
        try:
            _mark_sent(database, ids, adv_ids)
            break
        except sqlite3.OperationalError as e:
            if attempt == 4:
                raise SentNotRecorded(e) from e
            time.sleep(2 * (attempt + 1))
    if partly:
        raise partly
    return True


def _mark_sent(database, ids, adv_ids) -> None:
    with database.connect() as c:
        if adv_ids:
            for part in dbm.chunks(adv_ids):
                c.execute(f"UPDATE advisories SET notified=1 WHERE id IN ({','.join('?'*len(part))})", part)
        # Only what this email listed. A finding scored below min_severity stays pending, so it is
        # emailed if NVD later scores it higher.
        if ids:
            for part in dbm.chunks(ids):
                c.execute(f"UPDATE findings SET notified=CASE WHEN id IN (SELECT f.id FROM findings f JOIN cves "
                          f"ON cves.id=f.cve_id WHERE COALESCE(cves.severity, 'NONE') IN ('', 'NONE')) THEN {UNSCORED_SENT} ELSE 1 END "
                          f"WHERE id IN ({','.join('?'*len(part))})", part)
