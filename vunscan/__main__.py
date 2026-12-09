"""Command line. Examples:

    python -m vunscan serve            # web UI (run as a service)
    python -m vunscan scan             # one scan; exit code 0 = ok, 1 = failed (for Task Scheduler)
    python -m vunscan import inv.csv   # bulk-load inventory
    python -m vunscan test-email       # send a sample digest
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, db as dbm
from .config import load


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vunscan", description="Inventory-driven vulnerability watch")
    ap.add_argument("--config", help="path to config.toml")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the web UI")
    sc = sub.add_parser("scan", help="run one scan now")
    sc.add_argument("--no-email", action="store_true")
    sc.add_argument("--trigger", default="scheduled")
    im = sub.add_parser("import", help="import inventory CSV")
    im.add_argument("csv")
    sub.add_parser("test-email", help="send a sample digest to the configured recipients")
    sub.add_parser("check", help="check config, database and connectivity to the feeds")
    args = ap.parse_args(argv)
    cfg = load(args.config)
    database = dbm.Database(cfg.db_path)

    if args.cmd == "serve":
        import uvicorn
        from .web import create_app
        uvicorn.run(create_app(cfg), host=cfg.host, port=cfg.port, log_level="info", server_header=False)
        return 0

    if args.cmd == "scan":
        from .scanner import Scanner, ScanError
        try:
            result = Scanner(cfg, database).run(trigger=args.trigger, notify=not args.no_email)
        except ScanError as e:  # e.g. another scan is running
            print(f"ERROR: {e}", file=sys.stderr)
            return 2
        if result["status"] == "failed":
            print(f"ERROR: scan failed: {result.get('error')}", file=sys.stderr)
            return 1
        if result["status"] == "ok_email_failed":
            print("WARNING: scan ok but email could not be sent", file=sys.stderr)
            return 3
        return 0

    if args.cmd == "import":
        from .web import import_csv
        added, skipped, errors = import_csv(database, Path(args.csv).read_text(encoding="utf-8-sig"))
        print(f"Imported {added} asset groups, skipped {skipped} rows")
        for e in errors:
            print("  ", e)
        return 1 if errors else 0

    if args.cmd == "test-email":
        from . import notifier
        from .statuses import OPEN
        with database.connect() as c:
            ids = [r[0] for r in c.execute(f"SELECT id FROM findings WHERE status IN ({','.join('?'*len(OPEN))}) LIMIT 6", OPEN)]
        subject, html, text = notifier.render_digest(cfg, database, ids)
        notifier.send(cfg, "[TEST] " + subject, html, text)
        print("Sent to", ", ".join(cfg.mail_to))
        return 0

    if args.cmd == "check":
        from datetime import datetime, timedelta, timezone

        from .sources.feeds import Feeds
        ok = True
        print(f"Database: {cfg.db_path}")
        print(f"Email:    {cfg.smtp_host or 'NOT CONFIGURED'} -> {', '.join(cfg.mail_to) or 'no recipients'}")
        f = Feeds(cfg)
        week_ago = datetime.now(timezone.utc) - timedelta(days=7)
        for name, fn in [("NVD", lambda: f.cves_for_keyword("PowerStore", week_ago)),
                         ("CISA KEV", f.kev), ("EPSS", lambda: f.epss(["CVE-2021-44228"]))]:
            try:
                fn()
                print(f"{name:9} reachable")
            except Exception as e:  # noqa: BLE001
                ok = False
                print(f"{name:9} FAILED: {e}")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
