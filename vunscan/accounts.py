r"""Named sign-in accounts.

Passwords are stored as scrypt hashes (Python standard library, no extra package). Three roles:
- admin: everything, including people, advisory feeds, deleting, and accepting a risk
- operator: the daily work: scans, inventory, triage (every status except "risk accepted"; an accepted risk
  stays as the admin set it, apart from its owner and ticket)
- viewer: reads everything, changes nothing except their own password
What each role may do is decided in one place: web.required_role().

Lost every password? On the server, as an administrator:
    C:\VunScan\vunscan.cmd user reset-password <name>     (elsewhere: python -m vunscan ...)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time

from . import db as dbm

ROLES = {"admin": "Admin", "operator": "Operator", "viewer": "Viewer"}
RANK = {"viewer": 0, "operator": 1, "admin": 2}
MIN_PASSWORD = 10
# A username/login id: 1-32 characters, a letter or digit first, then letters, digits, dot,
# underscore or hyphen; no spaces.
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")   # ASCII only: no look-alike letters
# scrypt cost: OWASP's scrypt baseline (N=2^17, r=8, p=1): about 0.35 s and 128 MB per check. Older, weaker hashes
# are replaced at the next successful sign-in. At most two checks run at once, so a burst of sign-in
# attempts cannot exhaust the server's memory.
N, R, P = 2 ** 17, 8, 1
_MAXMEM = 256 * 1024 * 1024
_HASHING = threading.BoundedSemaphore(2)


class AccountError(ValueError):
    pass


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    with _HASHING:
        h = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, dklen=32, maxmem=_MAXMEM)
    b = lambda x: base64.b64encode(x).decode()
    return f"scrypt${N}${R}${P}${b(salt)}${b(h)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, h = stored.split("$")
        if kind != "scrypt":
            return False
        want = base64.b64decode(h)
        if not (2 ** 10 <= int(n) <= N and int(r) <= R and int(p) <= P):
            return False   # never let a stored value make us burn more memory than our own settings
        with _HASHING:
            got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                                 dklen=len(want), maxmem=_MAXMEM)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, want)


def needs_rehash(stored: str) -> bool:
    return not stored.startswith(f"scrypt${N}${R}${P}$")


# A real hash to check against when the name is unknown, so a wrong name takes as long as a wrong password.
_DUMMY = hash_password(secrets.token_hex(8))


def check_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME_RE.match(name):
        raise AccountError("A username is 1-32 characters: A-Z, 0-9, . _ or - (no spaces), starting with a letter or digit")
    return name


def check_password(password: str) -> str:
    if not (password or "").strip():
        raise AccountError("A password can't be only spaces")
    if len(password or "") < MIN_PASSWORD:
        raise AccountError(f"A password needs at least {MIN_PASSWORD} characters")
    if len(password) > 200:
        raise AccountError("A password can be at most 200 characters")
    return password


def generate_password() -> str:
    """Easy to read out or type: four groups of four, no look-alike characters."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))


def find(conn, name: str):
    return conn.execute("SELECT * FROM users WHERE name = ? COLLATE NOCASE", (name.strip(),)).fetchone()


def authenticate(conn, name: str, password: str):
    """The user row when the name and password match an active account, else None."""
    u = find(conn, name) if name and name.strip() else None
    ok = verify_password(password, u["pw_hash"] if u else _DUMMY)
    if not (u and ok and u["active"]):
        return None
    if needs_rehash(u["pw_hash"]):
        # Same password, stronger hash. (Other browsers signed in with the old hash sign in again once.)
        # Only if the hash is still the one just checked: a password reset in the meantime wins.
        conn.execute("UPDATE users SET pw_hash=? WHERE id=? AND pw_hash=?",
                     (hash_password(password), u["id"], u["pw_hash"]))
    conn.execute("UPDATE users SET last_login=? WHERE id=?", (dbm.now(), u["id"]))
    return find(conn, u["name"])


def add(conn, name: str, password: str, role: str | None = None):
    """role None: admin while there is no active admin (so the first account can manage the rest), else operator."""
    name = check_name(name)
    if role is None:
        role = "operator" if conn.execute("SELECT 1 FROM users WHERE role='admin' AND active=1").fetchone() else "admin"
    if role not in ROLES:
        raise AccountError(f"Role must be one of: {', '.join(ROLES)}")
    if find(conn, name):
        raise AccountError(f"There is already an account named '{name}'")
    now = dbm.now()
    conn.execute("INSERT INTO users (name, role, pw_hash, created_at, pw_changed_at) VALUES (?,?,?,?,?)",
                 (name, role, hash_password(check_password(password)), now, now))
    return find(conn, name)


def _get(conn, name: str):
    u = find(conn, name)
    if not u:
        raise AccountError(f"No account named '{name}'")
    return u


def set_password(conn, name: str, password: str) -> None:
    u = _get(conn, name)
    conn.execute("UPDATE users SET pw_hash=?, pw_changed_at=? WHERE id=?",
                 (hash_password(check_password(password)), dbm.now(), u["id"]))


def _admins_left(conn, without_id: int) -> int:
    return conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id != ?",
                        (without_id,)).fetchone()[0]


def set_role(conn, name: str, role: str) -> None:
    u = _get(conn, name)
    if role not in ROLES:
        raise AccountError(f"Role must be one of: {', '.join(ROLES)}")
    if u["role"] == "admin" and role != "admin" and u["active"] and not _admins_left(conn, u["id"]):
        raise AccountError("Keep at least one active admin, or nobody can manage VunScan from the web page")
    conn.execute("UPDATE users SET role=? WHERE id=?", (role, u["id"]))


def set_active(conn, name: str, active: bool) -> None:
    u = _get(conn, name)
    if not active and u["role"] == "admin" and u["active"] and not _admins_left(conn, u["id"]):
        raise AccountError("Keep at least one active admin, or nobody can manage VunScan from the web page")
    # Turning an account off also ends its sessions, as Sign Out does: otherwise turning it back on would make
    # cookies copied before (still within their hours) work again.
    conn.execute("UPDATE users SET active=?, logout_at=CASE WHEN ? THEN logout_at ELSE MAX(?, COALESCE(logout_at, 0) + 1) END "
                 "WHERE id=?", (int(active), int(active), int(time.time()), u["id"]))


def all_users(conn):
    return conn.execute("SELECT * FROM users ORDER BY active DESC, name COLLATE NOCASE").fetchall()


def seed(conn, password: str) -> bool:
    """First start (or upgrade from the shared password): no accounts yet -> an 'admin' account (role admin) with the
    password from config.toml. Returns True when it created one."""
    if not password or conn.execute("SELECT 1 FROM users").fetchone():
        return False
    now = dbm.now()
    conn.execute("INSERT INTO users (name, role, pw_hash, created_at, pw_changed_at) VALUES ('admin','admin',?,?,?)",
                 (hash_password(password), now, now))
    return True
