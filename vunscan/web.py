"""Web UI (FastAPI + server-rendered Jinja). No external CDNs - works on an isolated network."""
from __future__ import annotations

import csv
import re
import hashlib
import hmac
import io
import json
import secrets
import time

import httpx
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
import threading
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, accounts, branding, catalog, cpe, db as dbm, fixes, health as healthmod, importer, names, notifier, presets, selfcheck
from .config import Config, load
from .scanner import Scanner, ScanError, asset_identities
from .security import SECURITY_HEADERS, WEAK_SECRETS, UnsafeURL, csv_cell, redact_url, safe_next, safe_url, scrub
from .sources.feeds import Feeds
from .statuses import CATEGORIES, HANDLED, NEEDS_NOTE, OPEN, SEV_RANK, SEVERITIES, STATUSES, known_category

HERE = Path(__file__).parent
COOKIE = "vunscan_user"
FIX_FILTERS = {"released": {"released", "text_fix"}, "none": {"no_fix"}, "check": {"unknown", "listed", "already", "newer"}}
PREVIEW_SECONDS = 1800               # an import preview can be confirmed for 30 minutes
LOGIN_WINDOW = 15 * 60               # wrong passwords are counted over 15 minutes...
LOGIN_MAX_PER_CLIENT = 5             # ...5 per account from one client address...
LOGIN_MAX_PER_ADDRESS = 20           # ...20 for all accounts from one address (colleagues behind one proxy share it)...
LOGIN_MAX_TOTAL = 30                 # ...and 30 from everywhere together (a shared password is one secret)


class LoginThrottle:
    """Slows down password guessing. In memory: a restart clears it, which is fine for a web task
    that restarts rarely; what matters is that guessing is limited to a few tries per quarter hour."""

    def __init__(self, now=time.monotonic):
        self.now = now
        self.fails: dict[str, list[tuple[float, str]]] = {}   # key -> [(when, account name tried)]
        self.lock = threading.Lock()

    def _recent(self, key: str) -> list[tuple[float, str]]:
        cutoff = self.now() - LOGIN_WINDOW
        kept = [f for f in self.fails.get(key, []) if f[0] > cutoff]
        if kept:
            self.fails[key] = kept
        else:
            self.fails.pop(key, None)
        return kept

    def attempt(self, client: str, name: str = "") -> int:
        """Check and count one try in a single step, so parallel requests cannot all slip past the limit.
        Returns seconds to wait (0 = go ahead; the try is already counted as a failure until it succeeds)."""
        with self.lock:
            wait = self.wait(client, name)
            if not wait:
                self.failed(client, name)
            return wait

    def wait(self, client: str, name: str = "") -> int:
        """Seconds until this client may try this account again (0 = now). Wrong passwords for one account
        hold back that account from this address; a colleague behind the same proxy signing in to their own
        account is only held back if the address as a whole is spraying guesses. When many addresses are
        guessing at once (the total limit), only addresses that have failed themselves are held back, so
        nobody can lock the whole team out just by failing on purpose."""
        mine, everyone = self._recent(client), self._recent("*")
        this = [f for f in mine if f[1] == name.lower()]
        if len(this) >= LOGIN_MAX_PER_CLIENT:
            return int(this[0][0] + LOGIN_WINDOW - self.now()) + 1
        if len(mine) >= LOGIN_MAX_PER_ADDRESS:
            return int(mine[0][0] + LOGIN_WINDOW - self.now()) + 1
        if mine and len(everyone) >= LOGIN_MAX_TOTAL:
            return int(everyone[0][0] + LOGIN_WINDOW - self.now()) + 1
        return 0

    def tries_left(self, client: str, name: str = "") -> int:
        with self.lock:
            mine = self._recent(client)
            return max(0, min(LOGIN_MAX_PER_CLIENT - sum(1 for f in mine if f[1] == name.lower()),
                              LOGIN_MAX_PER_ADDRESS - len(mine)))

    def account_paused(self, client: str, name: str) -> bool:
        """True when this account (not the whole address) is what is paused."""
        with self.lock:
            return sum(1 for f in self._recent(client) if f[1] == name.lower()) >= LOGIN_MAX_PER_CLIENT

    def forget(self, name: str) -> None:
        """An admin reset or turned the account back on: its earlier wrong passwords no longer count."""
        with self.lock:
            for key in [k for k in self.fails if k != "*"]:
                kept = [f for f in self.fails[key] if f[1] != name.lower()]
                if kept:
                    self.fails[key] = kept
                else:
                    self.fails.pop(key, None)

    def failed(self, client: str, name: str = "") -> None:
        for key in (client, "*"):
            self.fails[key] = [*self._recent(key), (self.now(), name.lower())]

    def succeeded(self, client: str, name: str = "") -> None:
        """Forgets this client's wrong passwords for the account it just signed in to, and only those:
        signing in to your own account must not wipe the guesses you made at someone else's."""
        with self.lock:
            kept = [f for f in self.fails.get(client, []) if f[1] != name.lower()]
            if kept:
                self.fails[client] = kept
            else:
                self.fails.pop(client, None)
            glob = self.fails.get("*") or []
            for i in range(len(glob) - 1, -1, -1):   # the try counted in attempt() was not a wrong password:
                if glob[i][1] == name.lower():        # take back that entry, not the newest one (someone else's)
                    del glob[i]
                    break



async def _json(request: Request) -> dict:
    """A JSON object from the request body, or a 400 (never a 500 on malformed input)."""
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise HTTPException(400, "Expected a JSON object")
    return body


def _text(body: dict, key: str) -> str:
    v = body.get(key)
    return v.strip() if isinstance(v, str) else ""


def _texts(body: dict, key: str) -> list[str]:
    v = body.get(key)
    return [x.strip() for x in v if isinstance(x, str) and x.strip()] if isinstance(v, list) else []

def create_app(cfg: Config | None = None) -> FastAPI:
    cfg = cfg or load()
    # Refuse to start insecurely: a guessable cookie key lets anyone forge a sign-in, and an
    # empty password lets anyone on the network in. `open_access = true` is an explicit opt-out.
    if cfg.secret_key in WEAK_SECRETS or len(cfg.secret_key) < 32:
        raise SystemExit("config.toml: [app] secret_key must be a random string of 32+ characters "
                         "(the Windows installer generates one).")
    database = dbm.Database(cfg.db_path)
    with database.connect() as c:
        if accounts.seed(c, cfg.password):   # first start / upgrade from the shared password
            print("Created the sign-in account 'admin' with the password from config.toml.", flush=True)
        has_accounts = c.execute("SELECT 1 FROM users WHERE active=1").fetchone() is not None
    if not has_accounts and not cfg.open_access:
        raise SystemExit("No sign-in accounts yet. On this server run:  vunscan.cmd user init  (in a container: python -m vunscan user init; "
                         "or: ... user add <name>)\n"
                         "(or set [app] password in config.toml: the first start then creates an 'admin' account with it).")
    # Telemetry: FastAPI's built-in OpenTelemetry hooks are switched off explicitly, so the
    # app never exports traces/metrics even if OTEL_* / FASTAPI_OTEL_* variables are set.
    app = FastAPI(title=cfg.app_name, docs_url=None, redoc_url=None, openapi_url=None,
                  telemetry={"tracing": False, "metrics": False, "logs": False,
                             "operation_spans": False, "auto_configure": False})
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    tpl = Jinja2Templates(directory=HERE / "templates")
    tpl.env.globals.update(cfg=cfg, STATUSES=STATUSES, SEVERITIES=SEVERITIES, CATEGORIES=CATEGORIES, NEEDS_NOTE=NEEDS_NOTE,
                           CONF=cpe.CONFIDENCE_LABELS, version=__version__, PART_LABELS=cpe.PART_LABELS,
                           built_by=branding.built_by())
    tpl.env.filters["ago"] = _ago
    tpl.env.filters["d"] = lambda v: (v or "")[:10]
    tpl.env.filters["loads"] = dbm.loads
    tpl.env.filters["product_name"] = names.product_name
    tpl.env.filters["safe_url"] = safe_url
    tpl.env.filters["redact_url"] = redact_url
    tpl.env.globals["runtime_warning"] = dbm.runtime()["warning"]   # the Python in use cannot change while running
    tpl.env.globals["qs"] = lambda params, **kw: urlencode({k: v for k, v in {**params, **kw}.items() if v not in (None, "")})
    state = {"scan_thread": None, "scan_refused": "", "flash": {}}   # flash: signed-in name -> one message for their next page

    # ---------- auth: named accounts (accounts.py); open_access = demo only ----------
    def _key(pw_hash: str) -> bytes:
        # The password hash is part of the key, so a password change or reset signs that person out everywhere.
        return hashlib.sha256(f"{cfg.secret_key}\0{pw_hash}".encode()).digest()

    session_s, idle_s = cfg.session_hours * 3600, cfg.idle_minutes * 60

    def sign(uid: str, pw_hash: str, issued: int, seen: int | None = None) -> str:
        # Both times are signed: a copied cookie stops working session_hours after sign-in, or after
        # idle_minutes without a page being opened, whichever comes first.
        seen = issued if seen is None else seen
        sig = hmac.new(_key(pw_hash), f"{uid}|{issued}|{seen}".encode(), hashlib.sha256).hexdigest()
        return f"{uid}|{issued}|{seen}|{sig}"

    def current_user(request: Request) -> tuple[str, str, str] | None:
        """(name, role, refreshed cookie or "") of the signed-in person, or None."""
        raw = request.cookies.get(COOKIE, "")
        if not raw.isascii():   # "²" passes isdigit() but not int()
            return None
        parts = raw.rsplit("|", 3)
        if len(parts) != 4 or not parts[0] or not parts[1].isdigit() or not parts[2].isdigit():
            return None
        uid, issued, seen = parts[0], int(parts[1]), int(parts[2])
        now = time.time()
        if not (-300 < now - issued < session_s and -300 < now - seen < idle_s and issued <= seen):   # 5 min skew
            return None
        if uid.startswith("~"):   # open_access (demo): a typed name, no account
            name, role, pw_hash = uid[1:], "admin", ""
            if not (cfg.open_access and hmac.compare_digest(sign(uid, "", issued, seen).encode(), raw.encode())):
                return None
        else:
            if not uid.isdigit():
                return None
            with database.connect() as c:
                u = c.execute("SELECT name, role, pw_hash, active, logout_at FROM users WHERE id=?", (int(uid),)).fetchone()
            if not u or not u["active"] or issued <= (u["logout_at"] or 0) \
                    or not hmac.compare_digest(sign(uid, u["pw_hash"], issued, seen).encode(), raw.encode()):
                return None
            name, role, pw_hash = u["name"], u["role"], u["pw_hash"]
        # Still active: move "last seen" on (at most once a minute, so a page's many requests set it once).
        fresh = sign(uid, pw_hash, issued, int(now)) if now - seen >= 60 else ""
        return name, role, fresh

    throttle = LoginThrottle()
    pw_throttle = LoginThrottle()   # password changes: separate, so a login spray elsewhere can't block them
    cert_until = None
    if cfg.tls_cert:
        from . import tls
        cert_until = tls.expires(cfg.tls_cert, cfg.tls_password)   # read once; the server runs for months

    def health():
        days = (cert_until - datetime.now(timezone.utc)).days if cert_until else None
        return healthmod.check(database, backup_dir=cfg.backup_path, cert_days=days,
                               email_on=bool(cfg.smtp_host and cfg.mail_to))

    def put_cookie(resp, value: str):
        resp.set_cookie(COOKIE, value, httponly=True, samesite="lax", max_age=session_s,
                        secure=cfg.base_url.startswith("https://") or bool(cfg.tls_cert))
        return resp

    def set_session(resp, uid: str, pw_hash: str, signed_out_at: int = 0):
        # issued after the last Sign Out, even within the same second, or the new cookie would be refused
        return put_cookie(resp, sign(uid, pw_hash, max(int(time.time()), signed_out_at + 1)))

    # "https://host:8443" or a bare "host:8443"; never the empty string (that would trust requests with no Origin).
    trusted = {(urlsplit(o).netloc or o.split("/")[0]).lower() for o in [cfg.base_url, *cfg.trusted_origins] if o}
    trusted.discard("")
    ANYONE_MAY_POST = {"/logout", "/account/password"}
    NEEDS = {"operator": "Your account can view VunScan but not change it. Ask an admin.",
             "admin": "Only an admin can do this (people, advisory feeds, deleting, accepting a risk)."}

    def required_role(method: str, path: str) -> str:
        """Who may do what: the one place for it. Handlers only add checks that depend on the request body
        (accepting a risk needs an admin: see set_status)."""
        if path in ANYONE_MAY_POST:
            return "viewer"
        if path.startswith(("/people", "/api/feeds")) or method == "DELETE" or path.endswith("/delete"):
            return "admin"
        if method in ("GET", "HEAD", "OPTIONS"):
            return "operator" if path in ("/api/cpe-search", "/api/cpe-check", "/assets/new") else "viewer"   # viewers may open /edit: read-only
        return "operator"


    @app.middleware("http")
    async def require_login(request: Request, call_next):
        path = request.url.path
        # CSRF: state-changing requests must come from a page served by this app.
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            src = request.headers.get("origin") or request.headers.get("referer") or ""
            if urlsplit(src).netloc.lower() not in trusted | {request.url.netloc.lower()}:
                return PlainTextResponse("Cross-site request refused", status_code=403)
        if path.startswith("/static/") or path in ("/healthz", "/login"):
            return await call_next(request)
        who = await run_in_threadpool(current_user, request)   # a database read
        if not who:
            if path.startswith("/api/"):
                return JSONResponse({"error": "not signed in"}, status_code=401)
            # After signing in again, go back to the page the person was on. A form's POST address is not a
            # page (GET on it is a 405), so for a form use the page it was sent from.
            back_to = str(request.url.path) + (f"?{request.url.query}" if request.url.query else "")
            if request.method != "GET":
                ref = urlsplit(request.headers.get("referer", ""))
                same = ref.netloc.lower() == request.url.netloc.lower() and ref.path
                back_to = (ref.path + (f"?{ref.query}" if ref.query else "")) if same else "/"
            q = {"next": back_to}
            if request.cookies.get(COOKIE):
                q["error"] = "expired"   # they had a session: say why they are asked again
            return RedirectResponse("/login?" + urlencode(q), status_code=303)
        request.state.user, request.state.role, fresh = who
        if cfg.open_access and path.startswith("/people"):
            # Demo mode: anyone is an admin, so nobody may create real accounts that outlive the demo.
            if request.method == "GET":
                return render(request, "error.html", status_code=403, title="No accounts in demo mode",
                              text="This copy runs in demo mode (open_access), so anyone can sign in with any name and "
                                   "there are no accounts to manage. Turn open_access off in the settings file to "
                                   "manage people.")
            return PlainTextResponse("Demo mode has no accounts: turn open_access off to manage people", status_code=403)
        need = required_role(request.method, path)
        if accounts.RANK.get(who[1], 0) < accounts.RANK[need]:
            msg = NEEDS[need]
            if request.method == "GET" and not path.startswith("/api/"):   # a page this role doesn't get: go somewhere useful
                return RedirectResponse("/assets" if path == "/assets/new" else "/", status_code=303)
            if path.startswith("/api/"):
                return JSONResponse({"error": msg}, status_code=403)
            return PlainTextResponse(msg, status_code=403)
        resp = await call_next(request)
        # Not over a cookie the page itself set (password change, Sign Out), and only if the cookie is still
        # good now: a slow request that started before a password change or Sign Out must not bring it back.
        if fresh and request.url.path != "/logout" and COOKIE not in resp.headers.get("set-cookie", "") \
                and await run_in_threadpool(current_user, request):
            put_cookie(resp, fresh)
        return resp

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            if k == "Cache-Control" and request.url.path.startswith("/static/"):
                continue
            resp.headers.setdefault(k, v)
        if cfg.tls_cert:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return resp

    def render(request: Request, name: str, status_code: int = 200, **ctx):
        h = health()
        last = h["last_scan"]
        stale = "scan_overdue" in h["problems"]
        with database.connect() as c:
            new_count = c.execute("SELECT COUNT(*) FROM findings WHERE status='new'").fetchone()[0]
        running = state["scan_thread"] is not None and state["scan_thread"].is_alive()
        role = getattr(request.state, "role", "")
        return tpl.TemplateResponse(request, name, {"user": getattr(request.state, "user", None), "role": role,
                                                    "can_edit": role in ("operator", "admin"),
                                                    "is_admin": role == "admin", "last_scan": last,
                                                    "stale": stale, "health": h, "running": running, "nav_new": new_count,
                                                    "path": request.url.path, "today": dbm.today(), **ctx},
                                     status_code=status_code)

    @app.get("/healthz")
    def healthz():
        """For Site24x7 (or any monitor): 200 + VUNSCAN_OK when scans and email work, 503 + problem codes otherwise.
        No login needed; it reveals only problem codes and the last successful scan time."""
        h = health()
        body = {"status": "VUNSCAN_OK" if h["ok"] else "VUNSCAN_PROBLEM", "problems": h["problems"],
                "last_success": h["last_success"], "version": __version__}
        return JSONResponse(body, status_code=200 if h["ok"] else 503, headers={"Cache-Control": "no-store"})

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/", error: str = "", minutes: int = 15):
        if current_user(request):   # already signed in: go where they were heading
            return RedirectResponse(safe_next(next), status_code=303)
        # Only fixed messages: the page never shows text taken from the address bar.
        minutes = max(1, min(minutes, 15))
        message = {"empty": "Enter your username.",
                   "wrong": "Wrong username or password.",
                   "wrong1": "Wrong username or password. One more wrong try pauses sign-in to this account "
                             "from your network for 15 minutes.",
                   "wait": f"Too many wrong passwords. Sign-in to this account from your network is paused: try again "
                           f"in {minutes} minute{'s' if minutes != 1 else ''}, or ask an admin to reset your password "
                           "(that lifts the pause).",
                   "expired": "Your session ended. Sign in again to continue.",
                   "waitnet": f"Too many wrong passwords from your network. Sign-in from it is paused: try again "
                              f"in {minutes} minute{'s' if minutes != 1 else ''}.",
                   "badname": "Use letters, digits, dots, dashes or underscores in the username.",
                   "signedout": "You've signed out on every device and browser.",
                   }.get(error, "")
        # The username comes back in a short-lived cookie, not the address bar (history, proxy logs).
        name = request.cookies.get("vunscan_login_name", "")[:60]
        resp = tpl.TemplateResponse(request, "login.html", {"next": safe_next(next), "error": message, "name": name,
                                                            "info": error in ("expired", "signedout"),
                                                            "need_password": not cfg.open_access})
        resp.delete_cookie("vunscan_login_name", path="/login")
        return resp

    @app.post("/login")
    def login(request: Request, name: str = Form(...), password: str = Form(""), next: str = Form("/")):
        name = name.strip()[:60].replace("|", "")
        back = {"next": next}

        def again(**q):
            r = RedirectResponse("/login?" + urlencode({**q, **back}), status_code=303)
            r.set_cookie("vunscan_login_name", name, max_age=120, path="/login", httponly=True, samesite="lax",
                         secure=cfg.base_url.startswith("https://") or bool(cfg.tls_cert))   # as the session cookie
            return r
        if not name:
            return again(error="empty")
        resp = RedirectResponse(safe_next(next), status_code=303)
        if cfg.open_access:   # demo / lab: no accounts, a typed name only
            if not name.isascii() or not re.fullmatch(r"[\w.@\- ]+", name):
                return again(error="badname")
            return set_session(resp, "~" + name, "")
        client = request.client.host if request.client else "?"
        wait = throttle.attempt(client, name)
        if wait:
            return again(error="wait" if throttle.account_paused(client, name) else "waitnet",
                         minutes=max(1, round(wait / 60)))
        with database.connect() as c:
            u = accounts.authenticate(c, name, password)
        if not u:
            return again(error="wrong1" if throttle.tries_left(client, name) == 1 else "wrong")
        throttle.succeeded(client, name)
        return set_session(resp, str(u["id"]), u["pw_hash"], u["logout_at"] or 0)

    @app.get("/api/whoami")
    def whoami(request: Request):
        return {"user": request.state.user, "role": request.state.role}

    def _wants_page(request: Request) -> bool:
        # A person following a link (an old email, a bookmark) gets a page; scripts keep getting JSON.
        return (request.method == "GET" and not request.url.path.startswith(("/api/", "/static/"))
                and "text/html" in request.headers.get("accept", ""))

    def _error_page(request: Request, code: int):
        if code == 404:
            title, text = "Not found", ("This page doesn't exist. If you followed a link to a finding or an asset "
                                        "group, it may have been deleted.")
        elif code == 403:
            title, text = "Not allowed", "Your account can't open this page. Ask an admin if you need access."
        else:
            title, text = "Something went wrong", "VunScan couldn't show this page. Try again in a moment."
        try:
            return render(request, "error.html", code=code, title=title, text=text, status_code=code)
        except Exception:   # the page itself must never fail: fall back to plain text
            return PlainTextResponse(f"{code} {title}", status_code=code)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        if exc.status_code in (403, 404) and _wants_page(request):
            return _error_page(request, exc.status_code)
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(OverflowError)
    async def _too_big(request: Request, exc: OverflowError):
        # /assets/99999999999999999999/edit and the like: a number SQLite cannot hold matches nothing
        if _wants_page(request):
            return _error_page(request, 404)
        return JSONResponse({"error": "Not found"}, status_code=404)

    @app.post("/logout")
    def logout(request: Request):
        # Sign Out ends this person's sessions on the server too: a copied cookie stops working.
        if request.state.user and not cfg.open_access:
            with database.connect() as c:
                # A sign-in right after a Sign Out is stamped a second later (set_session), so "now" can be older
                # than that cookie: move past the last stamp too, or the cookie would outlive this Sign Out.
                c.execute("UPDATE users SET logout_at=MAX(?, COALESCE(logout_at, 0) + 1) WHERE name=? COLLATE NOCASE",
                          (int(time.time()), request.state.user))
        resp = RedirectResponse("/login?error=signedout" if not cfg.open_access else "/login", status_code=303)
        resp.delete_cookie(COOKIE)
        return resp

    # ---------- your account ----------
    @app.get("/account", response_class=HTMLResponse)
    def account_page(request: Request, done: str = ""):
        return _account(request, done=done)

    def _account(request: Request, done: str = "", error: str = ""):
        with database.connect() as c:
            me = accounts.find(c, request.state.user)
        return render(request, "account.html", me=me, done=done, error=error)

    @app.post("/account/password")
    def change_password(request: Request, current: str = Form(""), new: str = Form(""), confirm: str = Form("")):
        def fail(msg):   # shown directly: an error message never travels in the address bar
            return _account(request, error=msg)
        if cfg.open_access:
            return fail("Demo mode has no passwords")
        key = "pw:" + request.state.user.lower()
        if pw_throttle.attempt(key):
            return fail("Too many wrong passwords. Wait 15 minutes and try again")
        with database.connect() as c:
            if not accounts.authenticate(c, request.state.user, current):
                return fail("Your current password is not right")
            pw_throttle.succeeded(key)
            if new != confirm:
                return fail("The two new passwords are different")
            try:
                accounts.set_password(c, request.state.user, new)
            except accounts.AccountError as e:
                return fail(str(e))
            u = accounts.find(c, request.state.user)
        # keep this browser signed in (the old cookie stopped working with the old password)
        return set_session(RedirectResponse("/account?done=1", status_code=303), str(u["id"]), u["pw_hash"],
                           u["logout_at"] or 0)

    # ---------- people (admins only: see required_role) ----------
    def people_page(request: Request, **ctx):
        with database.connect() as c:
            people = accounts.all_users(c)
        return render(request, "people.html", people=people, ROLES=accounts.ROLES, **ctx)

    def flash_to(request: Request, **msg) -> RedirectResponse:
        """Post/redirect/get: changes answer with a redirect, so reloading the page never repeats them. The
        message (a one-time password included) is kept in memory for this person's next page only: it never
        goes into a URL, log or cookie."""
        state["flash"].setdefault(request.state.user.lower(), []).append(msg)
        return RedirectResponse("/people", status_code=303)

    @app.get("/people", response_class=HTMLResponse)
    def people(request: Request):
        msgs = state["flash"].pop(request.state.user.lower(), [])
        return people_page(request, issued_all=[m["issued"] for m in msgs if "issued" in m],
                           done_all=[m["done"] for m in msgs if "done" in m], error_all=[m["error"] for m in msgs if "error" in m])

    @app.post("/people", response_class=HTMLResponse)
    def people_add(request: Request, name: str = Form(""), role: str = Form("viewer")):
        pw = accounts.generate_password()
        try:
            with database.connect() as c:
                u = accounts.add(c, name, pw, role)
        except accounts.AccountError as e:
            return people_page(request, error=str(e), form={"name": name, "role": role})
        # Shown once, on the next page only (never in a URL, log or email).
        return flash_to(request, issued={"name": u["name"], "password": pw, "new": True})

    @app.post("/people/{uid:int}", response_class=HTMLResponse)
    def people_change(request: Request, uid: int, action: str = Form(""), role: str = Form("")):
        with database.connect() as c:
            u = c.execute("SELECT name FROM users WHERE id=?", (uid,)).fetchone()
            if not u:
                raise HTTPException(404)
            try:
                if action == "reset":
                    pw = accounts.generate_password()
                    accounts.set_password(c, u["name"], pw)
                    throttle.forget(u["name"])
                    resp = flash_to(request, issued={"name": u["name"], "password": pw})
                    if u["name"].lower() == request.state.user.lower():   # their own: keep this browser signed in
                        me = accounts.find(c, u["name"])
                        set_session(resp, str(me["id"]), me["pw_hash"], me["logout_at"] or 0)
                    return resp
                if action == "role":
                    accounts.set_role(c, u["name"], role)
                    done = f"{u['name']} is now {accounts.ROLES.get(role, role)}."
                    if u["name"].lower() == request.state.user.lower() and role != "admin":
                        return RedirectResponse("/", status_code=303)   # no longer allowed on People
                elif action in ("disable", "enable"):
                    if action == "disable" and u["name"].lower() == request.state.user.lower():
                        raise accounts.AccountError("You can't turn off your own account")
                    accounts.set_active(c, u["name"], action == "enable")
                    if action == "enable":
                        throttle.forget(u["name"])
                    done = (f"{u['name']} can sign in again." if action == "enable"
                            else f"{u['name']}'s account is off. They were signed out everywhere.")
                else:
                    raise HTTPException(400)
            except accounts.AccountError as e:
                return flash_to(request, error=str(e))
        return flash_to(request, done=done)

    # ---------- dashboard ----------
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        o = ",".join("?" * len(OPEN))
        with database.connect() as c:
            sev = {r["severity"] or "NONE": r["n"] for r in c.execute(
                f"""SELECT cves.severity, COUNT(*) n FROM findings f JOIN cves ON cves.id=f.cve_id
                    WHERE f.status IN ({o}) GROUP BY cves.severity""", OPEN)}
            kev = c.execute(f"SELECT COUNT(*) FROM findings f JOIN cves ON cves.id=f.cve_id WHERE f.status IN ({o}) AND cves.kev=1", OPEN).fetchone()[0]
            overdue = c.execute(f"SELECT COUNT(*) FROM findings WHERE status IN ({o}) AND due_date < ?", (*OPEN, dbm.today())).fetchone()[0]
            status_counts = {r["status"]: r["n"] for r in c.execute("SELECT status, COUNT(*) n FROM findings GROUP BY status")}
            assets_total = c.execute("SELECT COUNT(*), COALESCE(SUM(quantity),0) FROM assets WHERE active=1").fetchone()
            affected = c.execute(f"SELECT COUNT(DISTINCT asset_id) FROM findings WHERE status IN ({o})", OPEN).fetchone()[0]
            oow = c.execute("SELECT COUNT(*) FROM assets WHERE active=1 AND ((warranty_end IS NOT NULL AND warranty_end!='' AND warranty_end < ?) OR (eol_date IS NOT NULL AND eol_date!='' AND eol_date < ?))",
                            (dbm.today(), dbm.today())).fetchone()[0]
            attention = c.execute(f"""SELECT f.*, a.name asset, a.quantity, cves.severity, cves.cvss_score, cves.kev, cves.epss, cves.description
                                     FROM findings f JOIN assets a ON a.id=f.asset_id JOIN cves ON cves.id=f.cve_id
                                     WHERE f.status IN ({o})
                                     ORDER BY cves.kev DESC, CASE cves.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
                                              cves.cvss_score DESC LIMIT 8""", OPEN).fetchall()
            by_cat = c.execute(f"""SELECT a.category, cves.severity, COUNT(*) n FROM findings f JOIN assets a ON a.id=f.asset_id
                                   JOIN cves ON cves.id=f.cve_id WHERE f.status IN ({o}) GROUP BY a.category, cves.severity""", OPEN).fetchall()
            expiring = c.execute("""SELECT f.*, a.name asset FROM findings f JOIN assets a ON a.id=f.asset_id
                                    WHERE f.status='risk_accepted' AND f.accepted_until <= date('now','+30 day')
                                    ORDER BY f.accepted_until LIMIT 5""").fetchall()
            scans = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 14").fetchall()
            advisories = _advisory_rows(c, limit=6)
            plan_rows = c.execute(f"""SELECT f.asset_id, f.fixed_in, f.confidence, f.matched, a.name asset, a.quantity, a.version,
                                             cves.severity, cves.kev, cves.description, cves.configurations
                                      FROM findings f JOIN assets a ON a.id=f.asset_id JOIN cves ON cves.id=f.cve_id
                                      WHERE f.status IN ({o})""", OPEN).fetchall()
            # first-run checklist (HIG Writing: clear next steps on blank screens); VunScan's own row doesn't count
            mine = c.execute("SELECT COUNT(*), COALESCE(SUM(version=''),0) FROM assets WHERE active=1 AND preset!='vunscan-self'").fetchone()
            ok_scans = c.execute("SELECT COUNT(*) FROM scans WHERE status LIKE 'ok%'").fetchone()[0]
        setup = {"assets": mine[0], "no_version": mine[1], "scanned": ok_scans > 0, "email": bool(cfg.smtp_host and cfg.mail_to)}
        setup["done"] = setup["assets"] and not setup["no_version"] and setup["scanned"] and setup["email"]
        cats: dict[str, dict] = {}
        for r in by_cat:
            cats.setdefault(r["category"], {s: 0 for s in SEVERITIES})[r["severity"] or "NONE"] = r["n"]
        cats = dict(sorted(cats.items(), key=lambda kv: -sum(kv[1].values())))
        return render(request, "dashboard.html", sev=sev, kev=kev, overdue=overdue, status_counts=status_counts,
                      assets_total=assets_total, affected=affected, oow=oow, attention=attention, cats=cats,
                      expiring=expiring, scans=list(reversed(scans)), advisories=advisories, setup=setup,
                      plan=fixes.plan(plan_rows))

    # ---------- findings ----------
    PAGE_ROWS = 1000   # a browser table stays quick up to about this; the CSV export has no limit

    def query_findings(params: dict, limit: int | None = None):
        where, args = [], []
        status = params.get("status") or "open"
        if status == "open":
            where.append(f"f.status IN ({','.join('?'*len(OPEN))})"); args += OPEN
        elif status == "handled":
            where.append(f"f.status IN ({','.join('?'*len(HANDLED))})"); args += HANDLED
        elif status != "all":
            where.append("f.status = ?"); args.append(status)
        if params.get("severity"):
            where.append("cves.severity = ?"); args.append(params["severity"])
        if params.get("match") == "check":   # every match short of a confirmed version
            where.append("f.confidence != ?"); args.append(cpe.CONFIRMED)
        elif params.get("match") in cpe.CONFIDENCE_LABELS:
            where.append("f.confidence = ?"); args.append(params["match"])
        if params.get("category"):
            where.append("a.category = ?"); args.append(params["category"])
        if params.get("asset"):
            where.append("a.id = ?"); args.append(params["asset"])
        if params.get("kev") == "1":
            where.append("cves.kev = 1")
        if params.get("overdue") == "1":
            where.append("f.due_date < ?"); args.append(dbm.today())
        if params.get("q"):
            like = "%" + re.sub(r"([\\%_])", r"\\\1", params["q"]) + "%"
            where.append("(f.cve_id LIKE ? ESCAPE '\\' OR a.name LIKE ? ESCAPE '\\' OR a.model LIKE ? ESCAPE '\\' "
                         "OR cves.description LIKE ? ESCAPE '\\' OR f.owner LIKE ? ESCAPE '\\')")
            args += [like] * 5
        sql = f"""SELECT f.*, a.name asset, a.model, a.vendor, a.category, a.quantity, a.version, a.version_update, a.warranty_end,
                         cves.severity, cves.cvss_score, cves.kev, cves.kev_due, cves.epss, cves.description, cves.published,
                         cves.configurations
                  FROM findings f JOIN assets a ON a.id=f.asset_id JOIN cves ON cves.id=f.cve_id
                  {'WHERE ' + ' AND '.join(where) if where else ''}
                  ORDER BY cves.kev DESC, CASE cves.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
                           cves.cvss_score DESC, f.first_seen DESC"""
        def with_fix(rs):
            # Each row says what to do about it (fixes.state); "fix" filters on that answer.
            out = [{**dict(r), "fix": fixes.state(r, r["version"])} for r in rs]
            want = FIX_FILTERS.get(params.get("fix", ""))
            return [r for r in out if r["fix"]["code"] in want] if want else out
        with database.connect() as c:
            if limit is None or params.get("fix") in FIX_FILTERS:
                rows = with_fix(c.execute(sql, args).fetchall())
                return (rows, None) if limit is None else (rows[:limit], len(rows))
            c.execute("BEGIN")   # rows and count read the same snapshot, even while a scan writes
            rows = c.execute(sql + " LIMIT ?", [*args, limit + 1]).fetchall()
            if len(rows) <= limit:
                return with_fix(rows), len(rows)
            total = c.execute(f"SELECT COUNT(*) FROM ({sql})", args).fetchone()[0]
            return with_fix(rows[:limit]), total

    @app.get("/findings", response_class=HTMLResponse)
    def findings(request: Request):
        params = dict(request.query_params)
        rows, total = query_findings(params, PAGE_ROWS)
        with database.connect() as c:
            assets = c.execute("SELECT id, name FROM assets ORDER BY name").fetchall()
            # how sure the open findings are: confirmed by version, or to be checked by a person
            sure = dict(c.execute(f"""SELECT confidence, COUNT(*) FROM findings WHERE status IN ({','.join('?'*len(OPEN))})
                                      GROUP BY confidence""", OPEN).fetchall())
        return render(request, "findings.html", rows=rows, total=total, params=params, assets=assets, sure=sure)

    @app.get("/findings.csv")
    def findings_csv(request: Request):
        rows, _ = query_findings(dict(request.query_params))
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["cve", "severity", "cvss", "kev", "epss", "asset", "model", "category", "quantity", "version", "status",
                    "owner", "ticket", "note", "accepted_until", "due_date", "fixed_in", "confidence", "first_seen", "last_seen"])
        for r in rows:
            w.writerow([csv_cell(v) for v in [r["cve_id"], r["severity"], r["cvss_score"], "yes" if r["kev"] else "", r["epss"], r["asset"], r["model"],
                        r["category"], r["quantity"], r["version"], STATUSES[r["status"]]["label"], r["owner"], r["ticket"],
                        r["status_note"], r["accepted_until"], r["due_date"], r["fixed_in"],
                        cpe.CONFIDENCE_LABELS.get(r["confidence"]), r["first_seen"][:10], r["last_seen"][:10]]])
        return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",   # BOM: Excel reads UTF-8
                        headers={"Content-Disposition": f"attachment; filename=vunscan-findings-{dbm.today()}.csv"})

    @app.get("/findings/{fid:int}", response_class=HTMLResponse)
    def finding_detail(request: Request, fid: int):
        with database.connect() as c:
            f = c.execute("""SELECT f.*, a.name asset, a.model, a.vendor, a.category, a.quantity, a.version, a.version_update,
                                    a.build, a.warranty_end, a.eol_date, a.identifiers, cves.*,
                                    f.id AS fid
                             FROM findings f JOIN assets a ON a.id=f.asset_id JOIN cves ON cves.id=f.cve_id WHERE f.id=?""", (fid,)).fetchone()
            if not f:
                raise HTTPException(404)
            hist = c.execute("SELECT * FROM history WHERE finding_id=? ORDER BY id DESC", (fid,)).fetchall()
            siblings = c.execute("""SELECT f.id, f.status, a.name, a.quantity FROM findings f JOIN assets a ON a.id=f.asset_id
                                    WHERE f.cve_id=? AND f.id != ? AND f.status NOT IN ('resolved','not_affected')""",
                                 (f["cve_id"], fid)).fetchall()
        back = safe_next(request.query_params.get("back") or "/findings")
        back_label = {"/": "Overview", "/findings": "Findings"}.get(back.split("?")[0], "Back")
        return render(request, "finding_detail.html", f=f, hist=hist, siblings=siblings, back=back, back_label=back_label,
                      fix=fixes.state(f, f["version"]))

    @app.post("/api/findings/status")
    async def set_status(request: Request):
        body = await _json(request)
        return await run_in_threadpool(_set_status, request, body)   # SQLite waits for the scan's writes: not on the event loop

    def _set_status(request, body):
        if not isinstance(body.get("ids", []), list):
            return JSONResponse({"error": "Bad request"}, status_code=400)
        try:
            ids = [int(i) for i in body.get("ids", [])]
        except (TypeError, ValueError):
            return JSONResponse({"error": "Bad request"}, status_code=400)
        if any(not 0 < i < 2 ** 63 for i in ids):
            return JSONResponse({"error": "Bad request"}, status_code=400)
        status = body.get("status")
        if not isinstance(status, str):
            return JSONResponse({"error": "pick a status"}, status_code=400)
        note = str(body.get("note") or "").strip()
        owner, ticket = (v if isinstance(v, str) else None for v in (body.get("owner"), body.get("ticket")))
        # The expiry only matters for a risk acceptance (a stale date from an expired one must not block other changes).
        until = (body.get("accepted_until") or None) if status == "risk_accepted" else None
        if until:
            try:
                until = date.fromisoformat(str(until)).isoformat()
            except ValueError:
                return JSONResponse({"error": "Expiry must be a date (YYYY-MM-DD)"}, status_code=400)
            if until <= dbm.today():
                return JSONResponse({"error": "Expiry must be in the future"}, status_code=400)
        if status not in STATUSES or not ids:
            return JSONResponse({"error": "pick a status"}, status_code=400)
        if status == "risk_accepted" and request.state.role != "admin":
            # Only an admin accepts a risk or changes an acceptance. Anyone else may still set the owner and
            # ticket of an acceptance they leave exactly as it is; who accepted it stays on record.
            with database.connect() as c:
                same = all(r and r["status"] == "risk_accepted" and r["accepted_until"] == until and r["status_note"] == note
                           for r in (c.execute("SELECT status, accepted_until, status_note FROM findings WHERE id=?", (i,)).fetchone()
                                     for i in ids))
                if not same:
                    return JSONResponse({"error": NEEDS["admin"]}, status_code=403)
                for fid in ids:
                    c.execute("UPDATE findings SET owner=COALESCE(?, owner), ticket=COALESCE(?, ticket) WHERE id=?",
                              (owner, ticket, fid))
            return {"ok": True, "updated": len(ids)}
        if status == "risk_accepted":
            if not until:
                return JSONResponse({"error": "Risk acceptance needs an expiry date"}, status_code=400)
            if not note:
                return JSONResponse({"error": "Risk acceptance needs a justification"}, status_code=400)
            if until > (date.today() + timedelta(days=366)).isoformat():
                return JSONResponse({"error": "Acceptances can last at most one year"}, status_code=400)
        if request.state.role != "admin":
            with database.connect() as c:
                accepted = any(c.execute("SELECT 1 FROM findings WHERE id=? AND status='risk_accepted'", (i,)).fetchone()
                               for i in ids)
            if accepted:   # an admin's decision, with their justification: only an admin changes it
                return JSONResponse({"error": "Only an admin can change an accepted risk. You can still set its owner "
                                              "and ticket; when the device is upgraded, the scan closes it."}, status_code=403)
        if status in NEEDS_NOTE and not note:
            return JSONResponse({"error": "Add a short note explaining why"}, status_code=400)
        now = dbm.now()
        updated = 0
        with database.connect() as c:
            for fid in ids:
                cur = c.execute("""UPDATE findings SET status=?, status_note=?, status_by=?, status_at=?, accepted_until=?,
                             owner=COALESCE(?, owner), ticket=COALESCE(?, ticket) WHERE id=?""",
                                (status, note, request.state.user, now, until, owner, ticket, fid))
                if not cur.rowcount:   # deleted meanwhile (e.g. its asset was removed)
                    continue
                updated += 1
                label = STATUSES[status]["label"] + (f" until {until}" if status == "risk_accepted" else "")
                c.execute("INSERT INTO history (finding_id, at, actor, action, note) VALUES (?,?,?,?,?)",
                          (fid, now, request.state.user, label, note))
        return {"ok": True, "updated": updated}

    # ---------- inventory ----------
    def review_cutoff() -> str:
        """Inventory rows last checked before this need a look (versions drift; see README > Inventory)."""
        return (datetime.now(timezone.utc) - timedelta(days=cfg.review_days)).replace(microsecond=0).isoformat()

    @app.get("/assets", response_class=HTMLResponse)
    def assets(request: Request, q: str = "", category: str = "", unchecked: str = ""):
        o = ",".join("?" * len(OPEN))
        cutoff = review_cutoff()
        with database.connect() as c:
            rows = c.execute(f"""SELECT a.*,
                       (SELECT COUNT(*) FROM findings f WHERE f.asset_id=a.id AND f.status IN ({o})) open_n,
                       (SELECT COUNT(*) FROM findings f JOIN cves ON cves.id=f.cve_id WHERE f.asset_id=a.id AND f.status IN ({o}) AND cves.severity='CRITICAL') crit_n,
                       (SELECT COUNT(*) FROM findings f JOIN cves ON cves.id=f.cve_id WHERE f.asset_id=a.id AND f.status IN ({o}) AND cves.kev=1) kev_n
                FROM assets a WHERE (? = '' OR a.category = ?)
                  AND (? = '' OR a.name LIKE ? OR a.model LIKE ? OR a.vendor LIKE ? OR a.location LIKE ?)
                  AND (? = '' OR (a.active = 1 AND COALESCE(a.verified_at, '') < ?))
                ORDER BY a.category, a.vendor, a.model, a.name""",
                (*OPEN, *OPEN, *OPEN, category, category, q, f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%",
                 unchecked, cutoff)).fetchall()
            unchecked_n = c.execute("SELECT COUNT(*) FROM assets WHERE active=1 AND preset != ? AND COALESCE(verified_at,'') < ?",
                                    (selfcheck.PRESET_KEY, cutoff)).fetchone()[0]
            scanned = c.execute("SELECT 1 FROM scans WHERE status LIKE 'ok%' LIMIT 1").fetchone() is not None
        return render(request, "assets.html", rows=rows, q=q, category=category, unchecked=unchecked,
                      unchecked_n=unchecked_n, cutoff=cutoff, scanned=scanned)

    def asset_form(request: Request, asset=None, error: str = ""):
        prods = catalog.all_products(database)
        for p in prods:
            p["uses_update"] = any("#{u}" in i for i in p.get("identifiers") or [])
        by_key = {p["key"]: p for p in prods}
        preset_key = (asset["preset"] if "preset" in asset.keys() else "") if asset else ""   # a Row, or a form sent back
        current = by_key.get(preset_key) if preset_key else None
        return render(request, "asset_form.html", a=asset, error=error, presets=prods, presets_map=by_key, current=current,
                      status_code=400 if error else 200)

    @app.get("/assets/new", response_class=HTMLResponse)
    def asset_new(request: Request):
        return asset_form(request)

    @app.get("/assets/{aid:int}/edit", response_class=HTMLResponse)
    def asset_edit(request: Request, aid: int):
        with database.connect() as c:
            a = c.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
        if not a:
            raise HTTPException(404)
        return asset_form(request, a)

    @app.post("/assets/{aid:int}/checked")
    def asset_checked(aid: int):
        """Someone confirmed the recorded version is still what runs."""
        with database.connect() as c:
            if not c.execute("UPDATE assets SET verified_at=? WHERE id=?", (dbm.now(), aid)).rowcount:
                raise HTTPException(404)
        return RedirectResponse(f"/assets/{aid}/edit?checked=1", status_code=303)

    def _quantity(v) -> int:
        try:
            q = int(str(v).strip() or 1) if v is not None else 1
        except ValueError:
            raise ValueError("Quantity must be a whole number, like 4") from None
        if not 1 <= q <= 1_000_000:
            raise ValueError("Quantity must be between 1 and 1,000,000")
        return q

    def _clean_asset(form) -> dict:
        form = {k: v for k, v in form.items() if isinstance(v, str)}  # an uploaded file in a text field is ignored
        idents = []
        for line in (form.get("identifiers") or "").splitlines():
            if line.strip():
                idents.append(str(cpe.Identity.parse(line)))
        kws = [k.strip() for k in re.split(r"[,;\n]", form.get("keywords") or "") if k.strip()]
        data = {k: (form.get(k) or "").strip() for k in
                ("name", "category", "vendor", "model", "version", "version_update", "build", "location", "owner",
                 "warranty_end", "eol_date", "notes", "preset")}
        if not data["name"]:
            raise ValueError("Give the asset group a name")
        data["category"] = known_category(data["category"]) or "Other"
        data["quantity"] = _quantity(form.get("quantity"))
        data["identifiers"] = json.dumps(idents)
        data["keywords"] = json.dumps(kws)
        data["active"] = 1 if form.get("active", "1") in ("1", "on", "true") else 0
        if not idents and not kws:
            raise ValueError("Add at least one product identifier or keyword - otherwise nothing can be matched")
        if data.get("version_update") and data["version_update"] == data.get("version"):
            raise ValueError("The update / build field is the second part of the version, not the version again. "
                             "Leave it empty if the product has none.")
        return data

    @app.post("/assets")
    async def asset_create(request: Request):
        form = dict(await request.form())
        return await run_in_threadpool(_asset_create, request, form)   # SQLite waits for the scan's writes: not on the event loop

    def _asset_create(request, form):
        try:
            data = _clean_asset(form)
        except ValueError as e:
            return asset_form(request, _form_back(form, None), str(e))
        now = dbm.now()
        with database.connect() as c:
            cols = list(data) + ["created_at", "updated_at"]
            c.execute(f"INSERT INTO assets ({','.join(cols)}) VALUES ({','.join('?'*len(cols))})", (*data.values(), now, now))
        return RedirectResponse("/assets?saved=1", status_code=303)

    @app.post("/assets/{aid:int}")
    async def asset_update(request: Request, aid: int):
        form = dict(await request.form())
        return await run_in_threadpool(_asset_update, request, form, aid)   # SQLite waits for the scan's writes: not on the event loop

    def _asset_update(request, form, aid):
        try:
            data = _clean_asset(form)
        except ValueError as e:
            with database.connect() as c:   # keep what the form doesn't carry (when the version was last confirmed)
                stored = c.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
            return asset_form(request, {**(dict(stored) if stored else {}), **_form_back(form, aid)}, str(e))
        with database.connect() as c:
            cur = c.execute(f"UPDATE assets SET {', '.join(k + '=?' for k in data)}, updated_at=? WHERE id=?",
                            (*data.values(), dbm.now(), aid))
        if not cur.rowcount:
            raise HTTPException(404)   # deleted meanwhile: don't claim it was saved
        return RedirectResponse("/assets?saved=1", status_code=303)

    @app.post("/assets/{aid:int}/delete")
    def asset_delete(aid: int):
        with database.connect() as c:
            c.execute("DELETE FROM assets WHERE id=?", (aid,))
        return RedirectResponse("/assets", status_code=303)

    @app.get("/assets.csv")
    def assets_csv():
        buf = io.StringIO()
        w = csv.writer(buf)
        cols = ["id", "name", "category", "vendor", "model", "quantity", "version", "version_update", "build", "location", "owner",
                "warranty_end", "eol_date", "identifiers", "keywords", "notes"]
        w.writerow(cols)
        with database.connect() as c:
            for a in c.execute("SELECT * FROM assets ORDER BY category, name"):
                w.writerow([csv_cell("; ".join(dbm.loads(a[k])) if k in ("identifiers", "keywords") else a[k]) for k in cols])
        return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",   # BOM: Excel reads UTF-8
                        headers={"Content-Disposition": "attachment; filename=vunscan-inventory.csv"})

    # ---------- import: upload -> preview (nothing saved) -> confirm ----------
    staged: dict[str, tuple[float, importer.Plan]] = {}      # token -> plan, kept PREVIEW_SECONDS in this process

    XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

    @app.get("/assets/template.xlsx")
    def assets_template():
        return Response(importer.workbook(importer.EXAMPLES, examples=True), media_type=XLSX,
                        headers={"Content-Disposition": "attachment; filename=vunscan-inventory-template.xlsx"})

    @app.get("/assets.xlsx")
    def assets_xlsx():
        with database.connect() as c:
            rows = [dict(a) for a in c.execute("SELECT * FROM assets ORDER BY category, name")]
        return Response(importer.workbook(rows, examples=False), media_type=XLSX,
                        headers={"Content-Disposition": f"attachment; filename=vunscan-inventory-{dbm.today()}.xlsx"})

    @app.post("/assets/import")
    async def assets_import(request: Request, file: UploadFile):
        data = await file.read(importer.MAX_BYTES + 1)
        try:
            plan = await run_in_threadpool(importer.plan, database, file.filename or "", data)   # keep the UI responsive
        except importer.ImportError_ as e:
            return render(request, "import_preview.html", plan=None, error=str(e), filename=file.filename, token="")
        now = time.monotonic()
        for k in [k for k, (t, _) in staged.items() if now - t > PREVIEW_SECONDS]:
            staged.pop(k, None)
        while len(staged) >= 20:   # previews nobody confirmed: drop the oldest (each holds a whole file's rows)
            staged.pop(min(staged, key=lambda k: staged[k][0]))
        token = secrets.token_urlsafe(16)
        staged[token] = (now, plan)
        labels = {p["key"]: p["label"] for p in catalog.all_products(database)}
        return render(request, "import_preview.html", plan=plan, error=None, filename=file.filename, token=token,
                      labels=labels)

    @app.post("/assets/import/confirm")
    async def assets_import_confirm(token: str = Form(...)):
        item = staged.pop(token, None)
        if not item or time.monotonic() - item[0] > PREVIEW_SECONDS:   # the inventory may have changed since
            return RedirectResponse("/assets?import_expired=1", status_code=303)
        added, updated = await run_in_threadpool(importer.apply, database, item[1])
        return RedirectResponse("/assets?" + urlencode({"imported": added, "updated": updated}), status_code=303)

    # ---------- add-anything (dashboard sheet) ----------
    @app.get("/api/catalog")
    def api_catalog():
        out = []
        for p in catalog.all_products(database):
            row = {k: p.get(k) for k in ("key", "label", "category", "vendor", "identifiers", "keywords", "version_hint",
                                         "builtin", "hw", "match", "update_label")}
            # What a person reads: product names, not NVD identifiers; and whether the version has a second part
            row["names"] = list(dict.fromkeys(names.product_name(i) for i in p.get("identifiers") or []))
            row["uses_update"] = any("#{u}" in i for i in p.get("identifiers") or [])
            out.append(row)
        return {"products": out}

    @app.post("/api/assets/quick")
    async def api_asset_quick(request: Request):
        b = await _json(request)
        return await run_in_threadpool(_api_asset_quick, request, b)   # SQLite waits for the scan's writes: not on the event loop

    def _api_asset_quick(request, b):
        prod = catalog.find(database, _text(b, "product"))
        if not prod:
            return JSONResponse({"error": "Pick a product type first"}, status_code=400)
        name = _text(b, "name") or prod["label"]
        model = _text(b, "model")
        version, update = _text(b, "version"), _text(b, "version_update")
        if not any("#{u}" in i for i in prod["identifiers"]):
            update = ""   # this product's versions have no second part: a stray value would hide real matches
        elif update and update == version:
            return JSONResponse({"error": f"{prod.get('update_label') or 'Update'} is a separate part of the version "
                                          f"(e.g. {prod.get('version_hint') or 'build 14810'}). Leave it empty if you don't know it."},
                                status_code=400)
        category = known_category(_text(b, "category")) or prod["category"]
        idents = presets.expand(prod, model, "", "")
        try:
            idents = [str(cpe.Identity.parse(i)) for i in idents]
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        try:
            qty = _quantity(b.get("quantity"))
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        if not idents and not prod["keywords"]:
            return JSONResponse({"error": "This product type has nothing to match on"}, status_code=400)
        now = dbm.now()
        with database.connect() as c:
            aid = c.execute("""INSERT INTO assets (name, category, vendor, model, quantity, version, version_update, build,
                               location, identifiers, keywords, preset, created_at, updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            (name, category, prod["vendor"], model, qty, version,
                             update, _text(b, "build"),
                             _text(b, "location"), json.dumps(idents), json.dumps(prod["keywords"]),
                             prod["key"], now, now)).lastrowid
        return {"ok": True, "id": aid, "identifiers": idents}

    @app.post("/api/products")
    async def api_product_create(request: Request):
        b = await _json(request)
        return await run_in_threadpool(_api_product_create, request, b)   # SQLite waits for the scan's writes: not on the event loop

    def _api_product_create(request, b):
        label = _text(b, "label")
        if not label:
            return JSONResponse({"error": "Give the product a name"}, status_code=400)
        try:
            idents = [str(cpe.Identity.parse(i)).split("@")[0] for i in _texts(b, "identifiers")]
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        kws = _texts(b, "keywords")
        if not idents and not kws:
            return JSONResponse({"error": "Add at least one identifier or keyword"}, status_code=400)
        # "Matches model text": plain words separated by |, never a user regex (ReDoS).
        # Whole escaped words only: cutting the escaped text could leave a lone backslash (an invalid pattern).
        parts = []
        for m in _text(b, "match").split("|"):
            m = re.escape(m.strip().lower())
            if m and len("|".join(parts + [m])) <= 300:
                parts.append(m)
        match = "|".join(parts)
        key = catalog.slug(label)
        with database.connect() as c:
            if c.execute("SELECT 1 FROM products WHERE key=?", (key,)).fetchone() or catalog.find(database, key):
                return JSONResponse({"error": "A product with that name already exists"}, status_code=400)
            c.execute("""INSERT INTO products (key, label, category, vendor, match, identifiers, keywords, version_hint,
                         created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                      (key, label, known_category(_text(b, "category")) or "Other", _text(b, "vendor"), match,
                       json.dumps(idents), json.dumps(kws), _text(b, "version_hint"),
                       request.state.user, dbm.now()))
        return {"ok": True, "key": key}

    @app.delete("/api/products/{pid:int}")
    def api_product_delete(pid: int):
        with database.connect() as c:
            c.execute("DELETE FROM products WHERE id=?", (pid,))
        return {"ok": True}

    @app.post("/api/feeds")
    async def api_feed_create(request: Request):
        b = await _json(request)
        return await run_in_threadpool(_api_feed_create, request, b)   # SQLite waits for the scan's writes: not on the event loop

    def _api_feed_create(request, b):
        from .sources import advisories as adv
        url = _text(b, "url")[:1000]
        if not url.startswith("https://"):
            return JSONResponse({"error": "Feed URL must start with https://"}, status_code=400)
        try:
            urlsplit(url).port   # a port that isn't a number in range: say so, not "not a valid feed"
        except ValueError:
            return JSONResponse({"error": "That address has an invalid port number"}, status_code=400)
        try:
            items = adv.parse(Feeds(cfg).fetch_url(url))   # already off the event loop (a worker thread)
        except UnsafeURL as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        except httpx.HTTPStatusError as e:
            return JSONResponse({"error": f"The server answered HTTP {e.response.status_code}"}, status_code=400)
        except httpx.HTTPError:
            return JSONResponse({"error": "Could not connect to that address"}, status_code=400)
        except Exception:  # noqa: BLE001 - parse errors etc.; details are not echoed back
            return JSONResponse({"error": "That address did not return a valid RSS or Atom feed"}, status_code=400)
        name = _text(b, "name")[:80] or (urlsplit(url).hostname or "feed")
        try:
            with database.connect() as c:
                c.execute("INSERT INTO feeds (name, url, vendor, created_by, created_at) VALUES (?,?,?,?,?)",
                          (name, url, _text(b, "vendor").lower(), request.state.user, dbm.now()))
        except Exception:  # noqa: BLE001
            return JSONResponse({"error": "That feed is already added"}, status_code=400)
        return {"ok": True, "items": len(items), "sample": [i["title"] for i in items[:3]]}

    @app.post("/api/feeds/{fid:int}/toggle")
    def api_feed_toggle(fid: int):
        with database.connect() as c:
            c.execute("UPDATE feeds SET enabled = 1 - enabled WHERE id=?", (fid,))
        return {"ok": True}

    @app.delete("/api/feeds/{fid:int}")
    def api_feed_delete(fid: int):
        with database.connect() as c:
            c.execute("DELETE FROM feeds WHERE id=?", (fid,))
        return {"ok": True}

    @app.post("/api/advisories/{aid:int}/dismiss")
    def api_advisory_dismiss(aid: int):
        with database.connect() as c:
            c.execute("UPDATE advisories SET dismissed=1 WHERE id=?", (aid,))
        return {"ok": True}

    @app.get("/sources", response_class=HTMLResponse)
    def sources(request: Request):
        with database.connect() as c:
            feeds = c.execute("""SELECT f.*, (SELECT COUNT(*) FROM advisories a WHERE a.feed_id=f.id) n,
                                        (SELECT COUNT(*) FROM advisories a WHERE a.feed_id=f.id AND a.asset_ids != '[]') hits
                                 FROM feeds f ORDER BY f.id""").fetchall()
            advisories = _advisory_rows(c, limit=50, include_dismissed=True)
        return render(request, "sources.html", feeds=feeds, advisories=advisories,
                      products=[p for p in catalog.all_products(database) if not p["builtin"]])

    # ---------- scans / settings ----------
    @app.get("/scans", response_class=HTMLResponse)
    def scans(request: Request):
        with database.connect() as c:
            rows = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 60").fetchall()
        # When the next scheduled scan is due, in the server's local time.
        now = datetime.now().astimezone()
        upcoming = []
        for t in cfg.schedule_times:
            try:
                hh, mm = (int(x) for x in str(t).split(":")[:2])
            except ValueError:
                continue
            at = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
            upcoming.append(at if at > now else at + timedelta(days=1))
        nxt = min(upcoming) if upcoming else None
        next_scan = (f"{nxt:%H:%M} {'today' if nxt.date() == now.date() else 'tomorrow'}") if nxt else ""
        return render(request, "scans.html", rows=rows, refused=state["scan_refused"], next_scan=next_scan)

    @app.post("/scans/run")
    def scan_run():
        if state["scan_thread"] and state["scan_thread"].is_alive():
            return RedirectResponse("/scans", status_code=303)

        def job():
            try:
                Scanner(cfg, database).run(trigger="manual")
            except ScanError as e:   # e.g. the scheduled scan is running: say so on the Scans page
                state["scan_refused"] = str(e)
            except Exception as e:  # noqa: BLE001 - a crash here must not vanish with the thread
                state["scan_refused"] = f"The scan could not start: {scrub(e)}"
        state["scan_refused"] = ""
        state["scan_thread"] = threading.Thread(target=job, daemon=True)
        state["scan_thread"].start()
        return RedirectResponse("/scans?started=1", status_code=303)

    @app.get("/api/scan-status")
    def scan_status():
        with database.connect() as c:
            last = c.execute("SELECT id, status, started_at, finished_at FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        running = state["scan_thread"] is not None and state["scan_thread"].is_alive()
        return {"running": running, "last": dict(last) if last else None}

    @app.get("/settings", response_class=HTMLResponse)
    def settings(request: Request, sent: str = ""):
        return _settings(request, sent=sent)

    def _settings(request: Request, sent: str = "", error: str = ""):
        with database.connect() as c:
            feeds = [{"name": f["name"], "host": urlsplit(f["url"]).hostname or f["url"]}
                     for f in c.execute("SELECT name, url FROM feeds WHERE enabled=1 ORDER BY name")
                     if f["url"].startswith("https://")]   # only real outbound calls
        return render(request, "settings.html", sent=sent, error=error, presets=catalog.all_products(database), feeds=feeds,
                      runtime=dbm.runtime())

    @app.post("/settings/test-email")
    def test_email(request: Request):
        with database.connect() as c:
            ids = [r[0] for r in c.execute(f"SELECT id FROM findings WHERE status IN ({','.join('?'*len(OPEN))}) LIMIT 6", OPEN)]
        try:
            subject, html, text = notifier.render_digest(cfg, database, ids, {"test": True})
            notifier.send(cfg, "[TEST] " + subject, html, text)
        except Exception as e:  # noqa: BLE001
            return _settings(request, error=scrub(e)[:300])
        return RedirectResponse("/settings?sent=1", status_code=303)

    @app.get("/email/preview", response_class=HTMLResponse)
    def email_preview(kind: str = "digest"):
        # Email HTML must use inline styles (mail clients ignore stylesheets), so this page alone gets a
        # CSP that allows inline styles - and no scripts at all.
        csp = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"}
        if kind == "failure":
            html = notifier.render_failure(cfg, {"scan_id": 42, "error": "Could not fetch cpe:o:cisco:nx-os from NVD: ConnectTimeout"},
                                           "06:30:01  Scan #42 started (scheduled)\n06:30:31  SCAN FAILED")[1]
            return HTMLResponse(html, headers=csp)
        with database.connect() as c:
            ids = [r[0] for r in c.execute(f"SELECT id FROM findings WHERE status IN ({','.join('?'*len(OPEN))}) LIMIT 6", OPEN)]
        return HTMLResponse(notifier.render_digest(cfg, database, ids, {"scan_id": 0})[1], headers=csp)

    @app.get("/api/cpe-check")
    def cpe_check(key: str):
        """Evidence for a picked product: how many vulnerabilities NVD links to it."""
        from .sources.feeds import SearchUnavailable
        if not re.fullmatch(r"[aoh]:[\w.\-~%!\\+]+:[\w.\-~%!\\+]+", key or ""):
            return JSONResponse({"error": "Not a product identifier"}, status_code=400)
        try:
            return {"key": key, "name": names.product_name(key), "cves": Feeds(cfg).count_cves(key)}
        except SearchUnavailable as e:
            return JSONResponse({"error": str(e)}, status_code=503)
        except Exception as e:  # noqa: BLE001
            return JSONResponse({"error": f"VunScan couldn't reach NVD just now. ({scrub(e)})"}, status_code=502)

    @app.get("/api/cpe-search")
    def cpe_search(request: Request, q: str):
        # Operators and admins only (see required_role): each call spends the organisation's NVD quota.
        q = q.strip()[:100]
        if len(q) < 2:
            return {"results": []}
        from .sources.feeds import SearchUnavailable
        try:
            return {"results": Feeds(cfg).search_cpe(q, interactive=True)}
        except SearchUnavailable as e:
            return JSONResponse({"error": str(e) + " You can still save the product and watch it by keyword."},
                                status_code=503)
        except Exception as e:  # noqa: BLE001
            return JSONResponse({"error": "VunScan couldn't reach NVD just now, so nothing was searched. You can still "
                                          "save the product and watch it by keyword, and search again later. "
                                          f"(Details: {scrub(e)})"}, status_code=502)

    return app


def _advisory_rows(c, limit=6, include_dismissed=False):
    rows = c.execute(f"""SELECT a.*, f.name feed FROM advisories a JOIN feeds f ON f.id=a.feed_id
                         WHERE a.asset_ids != '[]' {'' if include_dismissed else 'AND a.dismissed=0'}
                         ORDER BY a.first_seen DESC, a.id DESC LIMIT ?""", (limit,)).fetchall()
    names = {r["id"]: r["name"] for r in c.execute("SELECT id, name FROM assets")}
    out = []
    for r in rows:
        d = dict(r)
        d["assets"] = [names[i] for i in json.loads(r["asset_ids"]) if i in names]
        d["cve_list"] = [x for x in r["cves"].split(",") if x]
        out.append(d)
    return out


def _form_back(form: dict, aid) -> dict:
    """Re-display a rejected form with what the user typed."""
    form = {k: v for k, v in form.items() if isinstance(v, str)}
    ids = [l.strip() for l in (form.get("identifiers") or "").splitlines() if l.strip()]
    kws = [k.strip() for k in re.split(r"[,;\n]", form.get("keywords") or "") if k.strip()]
    return {**form, "id": aid, "identifiers": json.dumps(ids), "keywords": json.dumps(kws),
            "active": form.get("active") == "1"}


def _ago(value: str | None) -> str:
    if not value:
        return "never"
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return value
    if dt.tzinfo is None:
        dt = dt.astimezone()
    secs = (datetime.now().astimezone() - dt).total_seconds()
    if secs < 90:
        return "just now"
    if secs < 3600:
        return f"{int(secs // 60)} min ago"
    if secs < 86400 * 2:
        return f"{int(secs // 3600)} h ago"
    return f"{int(secs // 86400)} days ago"
