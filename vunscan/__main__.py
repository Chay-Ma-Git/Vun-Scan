r"""Command line. Examples:

    vunscan.cmd serve            # web UI (run as a service)
    vunscan.cmd scan             # one scan; exit code 0 = ok, 1 = failed (for Task Scheduler)
    vunscan.cmd import inv.csv   # bulk-load inventory
    vunscan.cmd test-email       # send a sample digest
    vunscan.cmd user reset-password jdoe   # locked out? run this on the server in an elevated prompt

On Windows always use C:\VunScan\vunscan.cmd: it runs the installed copy with the installed config
and database, whatever folder the prompt is in. (Elsewhere: python -m vunscan ...)
"""
from __future__ import annotations

import argparse
import getpass
import shutil
import sys
import tempfile
from pathlib import Path

from . import __version__, accounts, db as dbm
from .config import load


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vunscan", description="Inventory-driven vulnerability watch")
    ap.add_argument("--config", help="path to config.toml")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--log", metavar="FILE", help="also append everything printed to FILE (the scheduled tasks use "
                                                  "logs\\web.log and logs\\scan.log)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the web UI")
    sc = sub.add_parser("scan", help="run one scan now")
    sc.add_argument("--no-email", action="store_true")
    sc.add_argument("--trigger", default="scheduled")
    im = sub.add_parser("import", help="import an inventory .xlsx or .csv (same rules as the web preview)")
    im.add_argument("csv", metavar="FILE", help=".xlsx or .csv")
    im.add_argument("--partial", action="store_true", help="import the good rows even if some rows have errors")
    sub.add_parser("test-email", help="send a sample digest to the configured recipients")
    sub.add_parser("check", help="check config, database and connectivity to the feeds")
    sub.add_parser("runtime", help="show the Python, SQLite and OpenSSL versions in use (exit 1 if SQLite needs updating)")
    sub.add_parser("backup", help="write a consistent copy of the database to the backup folder now")
    sub.add_parser("end-stopped-scans", help="mark scans cut off by stopping the tasks as failed, so Scan Now is "
                                             "not blocked (the installer runs this; only when no scan is running)")
    us = sub.add_parser("user", help="sign-in accounts: list, add, reset-password, role, disable, enable")
    us.add_argument("action", choices=["list", "add", "reset-password", "role", "disable", "enable", "init"],
                    help="init: create the first account 'admin' if there are no accounts (used by the installer)")
    us.add_argument("name", nargs="?", help="account name")
    us.add_argument("--role", choices=list(accounts.ROLES), help="for add (default: admin if there is none yet, else operator) and role")
    us.add_argument("--generate", action="store_true", help="make up a password and print it instead of asking for one")
    args = ap.parse_args(argv)
    if args.log:
        _log_to(args.log)
    cfg = load(args.config)
    database = dbm.Database(cfg.db_path)

    if args.cmd == "serve":
        return serve(cfg)

    if args.cmd == "user":
        return user_command(cfg, database, args)

    if args.cmd == "scan":
        from .scanner import Scanner, ScanError
        try:
            result = Scanner(cfg, database).run(trigger=args.trigger, notify=not args.no_email)
        except ScanError as e:  # e.g. another scan is running
            print(f"ERROR: {e}", file=sys.stderr)
            return 2
        # The scheduled task also keeps a daily backup (first scan of the day), whatever the scan's result.
        if not database.backed_up_today(cfg.backup_path):
            try:
                print(f"Backup written: {database.backup(cfg.backup_path, cfg.backup_keep)}")
            except Exception as e:  # noqa: BLE001 - a failed backup must not hide the scan's result
                print(f"WARNING: daily backup failed: {e}", file=sys.stderr)
        if result["status"] == "failed":
            print(f"ERROR: scan failed: {result.get('error')}", file=sys.stderr)
            return 1
        if result["status"] == "ok_email_failed":
            print("WARNING: scan ok but email could not be sent", file=sys.stderr)
            return 3
        return 0

    if args.cmd == "runtime":
        rt = dbm.runtime()
        print(f"Python {rt['python']}, SQLite {rt['sqlite']}, {rt['openssl']}")
        if rt["warning"]:
            print(f"WARNING: {rt['warning']}")
        return 1 if rt["warning"] else 0

    if args.cmd == "backup":
        try:
            print(f"Backup written: {database.backup(cfg.backup_path, cfg.backup_keep)}")
        except Exception as e:  # noqa: BLE001
            print(f"ERROR: backup failed: {e}", file=sys.stderr)
            return 1
        return 0

    if args.cmd == "end-stopped-scans":
        n = database.end_stopped_scans()
        print(f"Marked {n} unfinished scan(s) as failed." if n else "No unfinished scans.")
        return 0

    if args.cmd == "import":
        from . import importer
        path = Path(args.csv)
        if not path.is_file():
            print(f"ERROR: {path} is not a file", file=sys.stderr)
            return 1
        try:
            plan = importer.plan(database, path.name, path.read_bytes())
        except importer.ImportError_ as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        for note in plan.file_notes:
            print("note:", note)
        if plan.ignored_columns:
            print("note: columns ignored (not VunScan columns):", ", ".join(plan.ignored_columns))
        for r in plan.rows:
            for e in r.errors:
                print(f"  row {r.line}: ERROR {e}", file=sys.stderr)
            for n in r.notes:
                print(f"  row {r.line}: {n}")
        bad = plan.count("error")
        if bad and not args.partial:
            print(f"Nothing imported: {bad} row(s) have errors. Fix them, or pass --partial to import the other rows.",
                  file=sys.stderr)
            return 1
        added, updated = importer.apply(database, plan)
        print(f"Added {added} asset groups, updated {updated}, merged {plan.count('merge')} duplicate rows, "
              f"skipped {plan.count('skip')} rows without vendor/model, {bad} rows with errors")
        return 1 if bad else 0

    if args.cmd == "test-email":
        from . import notifier
        from .statuses import OPEN
        with database.connect() as c:
            ids = [r[0] for r in c.execute(f"SELECT id FROM findings WHERE status IN ({','.join('?'*len(OPEN))}) LIMIT 6", OPEN)]
        if not (cfg.smtp_host and cfg.mail_to):
            print(f"ERROR: email is not set up: add smtp_host and to = [...] under [email] in {cfg.config_path or 'config.toml'}",
                  file=sys.stderr)
            return 1
        subject, html, text = notifier.render_digest(cfg, database, ids, {"test": True})
        try:
            notifier.send(cfg, "[TEST] " + subject, html, text)
        except Exception as e:  # noqa: BLE001 - a plain message, not a traceback
            print(f"ERROR: the test email could not be sent: {e}", file=sys.stderr)
            return 1
        print("Sent to", ", ".join(cfg.mail_to))
        return 0

    if args.cmd == "check":
        from datetime import datetime, timedelta, timezone

        from .sources.feeds import Feeds
        ok = True
        rt = dbm.runtime()
        print(f"Runtime:  Python {rt['python']}, SQLite {rt['sqlite']}, {rt['openssl']}")
        if rt["warning"]:
            ok = False
            print(f"          WARNING: {rt['warning']}")
        print(f"Config:   {cfg.config_path or 'no config.toml next to the code: using defaults'}")
        try:
            with database.connect() as c:
                n = c.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
                quick = c.execute("PRAGMA quick_check").fetchone()[0]
            print(f"Database: {cfg.db_path} ({n} asset groups, integrity {quick})")
            ok = ok and quick == "ok"
        except Exception as e:  # noqa: BLE001
            ok = False
            print(f"Database: {cfg.db_path} FAILED: {e}")
        print(f"Email:    {cfg.smtp_host or 'NOT CONFIGURED'} -> {', '.join(cfg.mail_to) or 'no recipients'}")
        f = Feeds(cfg)
        week_ago = datetime.now(timezone.utc) - timedelta(days=7)
        from .sources.cisco import OpenVuln
        checks = [("NVD", lambda: f.cves_for_keyword("PowerStore", week_ago))]
        for name, on, fn in (("CISA KEV", cfg.use_kev, f.kev), ("EPSS", cfg.use_epss, lambda: f.epss(["CVE-2021-44228"]))):
            if on:
                checks.append((name, fn))
            else:   # turned off on purpose: not a failure
                print(f"{name:9} off (turned off in the settings)")
        cisco = OpenVuln(cfg)
        if cisco.enabled:   # signs in and asks about one NX-OS release
            checks.append(("Cisco", lambda: cisco.advisories("nxos", "9.3(5)")))
        else:
            print("Cisco    openVuln off (no credentials)")
        for name, fn in checks:
            try:
                fn()
                print(f"{name:9} reachable")
            except Exception as e:  # noqa: BLE001
                ok = False
                print(f"{name:9} FAILED: {e}")
        return 0 if ok else 1
    return 0


class _LogFile:
    """An append-only log that stays small while the process runs (the web task runs for months): past
    keep_bytes it becomes <name>.1, replacing the older copy, and a new file starts."""

    def __init__(self, path: Path, keep_bytes: int):
        import threading
        self.path, self.keep, self.lock = path, keep_bytes, threading.Lock()
        if path.exists() and path.stat().st_size > keep_bytes:
            self._rotate()
        self.f = open(path, "a", encoding="utf-8", errors="replace")   # noqa: SIM115 - lives as long as the process

    def _rotate(self) -> None:
        try:
            self.path.replace(self.path.with_suffix(self.path.suffix + ".1"))
        except OSError:
            pass          # e.g. someone has web.log.1 open on Windows: keep writing, try again later

    def write(self, text: str) -> None:
        with self.lock:
            self.f.write(text)
            self.f.flush()
            if self.f.tell() > self.keep:
                self.f.close()
                self._rotate()
                self.f = open(self.path, "a", encoding="utf-8", errors="replace")  # noqa: SIM115


class _Tee:
    """Writes to the console and to a log file. Task Scheduler throws a task's output away, so
    without this a service that cannot start leaves no message anywhere."""

    def __init__(self, stream, log: _LogFile):
        self.stream, self.log = stream, log

    def write(self, text):
        if self.stream:
            try:
                self.stream.write(text)
            except (OSError, ValueError):
                pass
        self.log.write(text)
        return len(text)

    def flush(self):
        if self.stream:
            try:
                self.stream.flush()
            except (OSError, ValueError):
                pass

    def isatty(self):
        return False


def _log_to(path: str, keep_bytes: int = 5 * 1024 * 1024) -> None:
    from datetime import datetime
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    log = _LogFile(p, keep_bytes)                      # keeps one older copy: at most about 2 x keep_bytes
    log.write(f"\n===== {datetime.now():%Y-%m-%d %H:%M:%S}  vunscan {' '.join(sys.argv[1:])} =====\n")
    sys.stdout, sys.stderr = _Tee(sys.stdout, log), _Tee(sys.stderr, log)


LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def serve(cfg) -> int:
    import uvicorn
    from .web import create_app
    if cfg.open_access and cfg.host not in LOOPBACK:
        raise SystemExit("open_access (demo mode, no passwords) only works with host = \"127.0.0.1\". "
                         "Turn it off in config.toml to serve the network.")
    app = create_app(cfg)
    kw = {"host": cfg.host, "port": cfg.port, "log_level": "info", "server_header": False}
    if not cfg.tls_cert:
        uvicorn.run(app, **kw)
        return 0
    from . import tls
    for old in Path(cfg.data_dir).glob("tls-*"):   # left behind if the server was killed while starting
        shutil.rmtree(old, ignore_errors=True)
    with tempfile.TemporaryDirectory(dir=cfg.data_dir, prefix="tls-") as tmp:
        try:
            kw.update(tls.files(cfg.tls_cert, cfg.tls_key, cfg.tls_password, tmp))
        except tls.TLSError as e:
            raise SystemExit(f"config.toml [app] tls_cert: {e}") from e
        config = uvicorn.Config(app, **kw)
        config.load()   # reads the key into memory...
    # ...so the temporary (encrypted) PEM copy of a .pfx key is already deleted while the server runs.
    until = tls.expires(cfg.tls_cert, cfg.tls_password)
    print(f"HTTPS on port {cfg.port} with {cfg.tls_cert}" + (f", valid until {until:%Y-%m-%d}" if until else ""),
          flush=True)
    uvicorn.Server(config).run()
    return 0


def _ask_password(generate: bool) -> str | None:
    from . import accounts
    if generate:
        return accounts.generate_password()
    for _ in range(3):
        pw = getpass.getpass("New password (at least 10 characters, not shown): ")
        if pw != getpass.getpass("Same password again: "):
            print("The two passwords are different. Try again.", file=sys.stderr)
            continue
        try:
            return accounts.check_password(pw)
        except accounts.AccountError as e:
            print(e, file=sys.stderr)
    return None


def _init_admin(cfg, database) -> int:
    """No accounts yet -> 'admin' (role admin). Password: [app] password from an older config.toml, else
    VUNSCAN_NEW_PASSWORD (the installer's -UiPassword, kept off the command line), else generated.
    It is printed once and never written to a file."""
    import os
    from . import accounts
    with database.connect() as c:
        if c.execute("SELECT 1 FROM users").fetchone():
            print("Accounts already exist: nothing to do.")
            return 0
        pw = cfg.password or os.environ.get("VUNSCAN_NEW_PASSWORD") or accounts.generate_password()
        try:
            accounts.check_password(pw)
        except accounts.AccountError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        accounts.seed(c, pw)
    source = "the password from config.toml" if cfg.password else "this password"
    print(f"FIRST SIGN-IN: name admin, {source}: {pw}")
    return 0


def user_command(cfg, database, args) -> int:
    from . import accounts
    # Print where we are working, so nobody resets an account in the wrong copy of VunScan.
    print(f"Config:   {cfg.config_path or 'no config.toml next to the code: using defaults'}")
    print(f"Database: {cfg.db_path}")
    if args.action == "list":
        with database.connect() as c:
            rows = accounts.all_users(c)
        if not rows:
            print("No accounts yet. Add one:  vunscan.cmd user add <name>")
        for u in rows:
            print(f"  {u['name']:<30} {u['role']:<8} {'on ' if u['active'] else 'off'}  last sign-in {u['last_login'] or 'never'}")
        return 0
    if args.action == "init":
        return _init_admin(cfg, database)
    if not args.name:
        print("ERROR: give the account name, e.g.  vunscan.cmd user " + args.action + " jdoe", file=sys.stderr)
        return 2
    try:
        with database.connect() as c:
            if args.action == "add":
                pw = _ask_password(args.generate)
                if pw is None:
                    return 1
                u = accounts.add(c, args.name, pw, args.role)
                print(f"Added {u['name']} ({u['role']}).")
            elif args.action == "reset-password":
                u = accounts.find(c, args.name)
                if not u:
                    raise accounts.AccountError(f"No account named '{args.name}'. "
                                                "See them with:  vunscan.cmd user list")
                pw = _ask_password(args.generate)
                if pw is None:
                    return 1
                accounts.set_password(c, args.name, pw)
                if not u["active"]:   # locked out because the account was turned off: turn it back on
                    accounts.set_active(c, args.name, True)
                    print("The account was turned off; it is on again.")
                print(f"New password set for {u['name']}. They are signed out everywhere.")
            elif args.action == "role":
                if not args.role:
                    raise accounts.AccountError("Give the new role: --role admin, --role operator or --role viewer")
                accounts.set_role(c, args.name, args.role)
                print(f"{args.name} is now {args.role}.")
            else:
                accounts.set_active(c, args.name, args.action == "enable")
                print(f"{args.name} is {'on' if args.action == 'enable' else 'off'}.")
    except accounts.AccountError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if args.generate and args.action in ("add", "reset-password"):
        print(f"Password: {pw}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
