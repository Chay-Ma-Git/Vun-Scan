"""Configuration loaded from config.toml (next to the app, or VUNSCAN_CONFIG)."""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Config:
    app_name: str = "VunScan"
    base_url: str = "http://localhost:8080"
    host: str = "0.0.0.0"
    port: int = 8080
    data_dir: Path = ROOT / "data"
    password: str = ""              # first start only: the password of the 'admin' account it creates
    secret_key: str = "change-me"   # signs the login cookie (must be replaced; the app refuses to start otherwise)
    open_access: bool = False       # demo / lab only: anyone who types a name is an admin
    trusted_origins: list[str] = field(default_factory=list)  # extra Origin hosts for a reverse proxy
    # HTTPS: a certificate for the server's name, as a .pfx (with tls_password) or PEM files (cert + key).
    tls_cert: str = ""
    tls_key: str = ""
    tls_password: str = ""
    review_days: int = 180          # inventory rows nobody has checked for this long are flagged
    session_hours: int = 12         # a sign-in lasts a working day...
    idle_minutes: int = 120         # ...or ends sooner after this long without opening a page
    # scanning
    schedule_times: list[str] = field(default_factory=lambda: ["06:30", "14:30"])
    nvd_api_key: str = ""
    proxy: str = ""
    ca_bundle: str = ""             # corporate TLS-inspection CA, if any
    use_kev: bool = True
    use_epss: bool = True
    self_monitor: bool = True       # VunScan tracks its own Python, OS and package vulnerabilities
    keyword_lookback_days: int = 120
    offline_fixtures: str = ""      # folder of NVD-shaped JSON (demo / tests)
    cisco_client_id: str = ""       # Cisco PSIRT openVuln API (optional): Cisco's own affected-version answers
    cisco_client_secret: str = ""
    backup_dir: str = ""            # where daily database backups go (default: <data_dir>/backups)
    backup_keep: int = 14           # how many daily backups to keep
    # SLA in days by severity (due date = first seen + SLA)
    sla_days: dict = field(default_factory=lambda: {"CRITICAL": 15, "HIGH": 30, "MEDIUM": 90, "LOW": 180, "NONE": 365})
    # email
    smtp_host: str = ""
    smtp_port: int = 25
    smtp_starttls: bool = False
    smtp_ssl: bool = False
    smtp_user: str = ""
    smtp_password: str = ""
    mail_from: str = "vunscan@localhost"
    mail_to: list[str] = field(default_factory=list)
    send_when: str = "new"          # "new" = only when something new/changed, "always" = every scan
    min_severity: str = "LOW"       # ignore new findings below this in emails
    config_path: str = ""           # the file these settings were read from (shown by the command line)

    @property
    def db_path(self) -> Path:
        return Path(self.data_dir) / "vunscan.db"

    @property
    def backup_path(self) -> Path:
        if not self.backup_dir:
            return Path(self.data_dir) / "backups"
        p = Path(self.backup_dir)
        return p if p.is_absolute() else self.base_dir / p   # relative to the settings file, not the current directory

    @property
    def base_dir(self) -> Path:
        """Relative paths in the settings file are relative to its own folder (on Windows that is the install
        folder; in a container it is wherever the file is mounted, e.g. a persistent volume)."""
        return Path(self.config_path).parent if self.config_path else ROOT


def _int(section: dict, key: str, default: int) -> int:
    v = section.get(key, default)
    if isinstance(v, bool) or not isinstance(v, (int, str)) or not str(v).strip().lstrip("-").isdigit():
        raise SystemExit(f"config.toml: {key} must be a whole number (it is {v!r})")
    return int(v)


# The type each setting must have. A wrong type used to crash later with a traceback, or be read wrongly
# without a word (trusted_origins = "https://x" read as a list of letters).
TYPES = {
    "app": {"name": str, "base_url": str, "host": str, "port": (int, str), "password": str, "secret_key": str,
            "open_access": bool, "trusted_origins": list, "tls_cert": str, "tls_key": str, "tls_password": str,
            "review_days": (int, str), "session_hours": (int, str), "idle_minutes": (int, str), "backup_dir": str,
            "backup_keep": (int, str), "data_dir": str},
    "scan": {"times": list, "nvd_api_key": str, "proxy": str, "ca_bundle": str, "use_kev": bool, "use_epss": bool,
             "self_monitor": bool, "keyword_lookback_days": (int, str), "offline_fixtures": str,
             "cisco_client_id": str, "cisco_client_secret": str, "sla_days": dict},
    "email": {"smtp_host": str, "smtp_port": (int, str), "starttls": bool, "ssl": bool, "username": str,
              "password": str, "from": str, "to": (list, str), "send_when": str, "min_severity": str},
}
TYPE_WORDS = {str: "text in quotes", int: "a whole number", bool: "true or false", list: "a list like [\"a\", \"b\"]",
              dict: "a table", (int, str): "a whole number", (list, str): "an address or a list of addresses"}
PATH_KEYS = (("app", "data_dir"), ("app", "backup_dir"), ("app", "tls_cert"), ("app", "tls_key"),
             ("scan", "ca_bundle"), ("scan", "offline_fixtures"))


def _types(raw: dict) -> list[str]:
    out = []
    for section, keys in TYPES.items():
        sec = raw.get(section, {})
        if not isinstance(sec, dict):
            out.append(f"[{section}] must be a section (a line [{section}] followed by its settings)")
            continue
        for k, want in keys.items():
            if k not in sec:
                continue
            v = sec[k]
            wants = want if isinstance(want, tuple) else (want,)
            ok = isinstance(v, wants) and (bool in wants or not isinstance(v, bool))   # True is an int in Python
            if ok and isinstance(v, list):
                ok = all(isinstance(x, str) for x in v)
            if not ok:
                out.append(f"[{section}] {k} must be {TYPE_WORDS[want]} (it is {v!r})")
    for section, k in PATH_KEYS:   # "D:\backups\new" in double quotes: \b and \n become control characters
        v = raw.get(section, {}).get(k) if isinstance(raw.get(section, {}), dict) else None
        if isinstance(v, str) and any(ord(ch) < 32 for ch in v):
            out.append(f"[{section}] {k} has a backslash that TOML read as a special character ({v!r}). Write "
                       f"Windows paths in single quotes, e.g. 'D:\\VunScan\\data'")
    return out


def load(path: str | os.PathLike | None = None) -> Config:
    named = path or os.environ.get("VUNSCAN_CONFIG")
    path = Path(named or ROOT / "config.toml")
    cfg = Config(config_path=str(path))
    if path.is_dir():
        raise SystemExit(f"{path} is a folder: name the settings file itself (config.toml).")
    if not path.exists():
        if named:   # asked for by name: a missing file is a mistake (an unmounted volume, a typo), not "use defaults"
            raise SystemExit(f"The settings file {path} does not exist. Check the path (--config or VUNSCAN_CONFIG), "
                             "and that the volume holding it is mounted.")
        cfg.config_path = ""
        return cfg
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8-sig"))   # utf-8-sig: PowerShell 5.1 writes a BOM
    except tomllib.TOMLDecodeError as e:   # a plain message for whoever edited the file in Notepad, not a traceback
        hint = " A Windows path needs single quotes: 'C:\\VunScan\\certs\\x.pfx'." if "escape" in str(e).lower() else ""
        raise SystemExit(f"{path} has a mistake: {e}.{hint}") from None
    except UnicodeDecodeError:
        raise SystemExit(f"{path} is not saved as UTF-8. In Notepad: File > Save As > Encoding: UTF-8.") from None
    wrong = _types(raw)
    if wrong:
        raise SystemExit(f"{path} has settings VunScan cannot use:\n  - " + "\n  - ".join(wrong))
    app = raw.get("app", {})
    scan = raw.get("scan", {})
    mail = raw.get("email", {})
    cfg.app_name = app.get("name", cfg.app_name)
    cfg.base_url = app.get("base_url", cfg.base_url).rstrip("/")
    cfg.host = app.get("host", cfg.host)
    cfg.port = _int(app, "port", cfg.port)
    cfg.password = app.get("password", "")
    cfg.secret_key = app.get("secret_key", cfg.secret_key)
    cfg.open_access = bool(app.get("open_access", False))
    cfg.trusted_origins = list(app.get("trusted_origins", []))
    cfg.tls_cert = app.get("tls_cert", "")
    cfg.tls_key = app.get("tls_key", "")
    cfg.tls_password = app.get("tls_password", "") or os.environ.get("VUNSCAN_TLS_PASSWORD", "")
    cfg.review_days = _int(app, "review_days", cfg.review_days)
    cfg.session_hours = _int(app, "session_hours", cfg.session_hours)
    cfg.idle_minutes = _int(app, "idle_minutes", cfg.idle_minutes)
    cfg.backup_dir = app.get("backup_dir", "")
    cfg.backup_keep = _int(app, "backup_keep", cfg.backup_keep)
    if app.get("data_dir"):
        d = Path(app["data_dir"])
        cfg.data_dir = d if d.is_absolute() else cfg.base_dir / d   # relative to this file's folder
    cfg.schedule_times = list(scan.get("times", cfg.schedule_times))
    cfg.nvd_api_key = scan.get("nvd_api_key", "") or os.environ.get("NVD_API_KEY", "")
    cfg.proxy = scan.get("proxy", "")
    cfg.ca_bundle = scan.get("ca_bundle", "")
    cfg.use_kev = scan.get("use_kev", True)
    cfg.use_epss = scan.get("use_epss", True)
    cfg.self_monitor = scan.get("self_monitor", True)
    cfg.keyword_lookback_days = _int(scan, "keyword_lookback_days", 120)
    cfg.offline_fixtures = scan.get("offline_fixtures", "")
    cfg.cisco_client_id = scan.get("cisco_client_id", "") or os.environ.get("VUNSCAN_CISCO_CLIENT_ID", "")
    cfg.cisco_client_secret = scan.get("cisco_client_secret", "") or os.environ.get("VUNSCAN_CISCO_CLIENT_SECRET", "")
    cfg.sla_days.update({k.upper(): _int(scan.get("sla_days", {}), k, 0) for k in scan.get("sla_days", {})})
    cfg.smtp_host = mail.get("smtp_host", "")
    cfg.smtp_port = _int(mail, "smtp_port", 25)
    cfg.smtp_starttls = mail.get("starttls", False)
    cfg.smtp_ssl = mail.get("ssl", False)
    cfg.smtp_user = mail.get("username", "")
    cfg.smtp_password = mail.get("password", "") or os.environ.get("VUNSCAN_SMTP_PASSWORD", "")
    cfg.mail_from = mail.get("from", cfg.mail_from)
    to = mail.get("to", [])
    cfg.mail_to = [to] if isinstance(to, str) else list(to)   # a single address written as a string
    cfg.send_when = mail.get("send_when", "new")
    cfg.min_severity = str(mail.get("min_severity", "LOW")).upper()
    problems = check(cfg, raw)
    if problems:
        raise SystemExit(f"{path} has settings VunScan cannot use:\n  - " + "\n  - ".join(problems))
    return cfg


SWITCHES = {"app": ["open_access"], "scan": ["use_kev", "use_epss", "self_monitor"], "email": ["starttls", "ssl"]}


def check(cfg: Config, raw: dict | None = None) -> list[str]:
    """Settings that would otherwise fail later and quietly (a misspelt value is not an error in TOML)."""
    import re
    out = []
    for section, keys in SWITCHES.items():   # "false" in quotes is a string, and any string counts as on
        for k in keys:
            v = (raw or {}).get(section, {}).get(k)
            if v is not None and not isinstance(v, bool):
                out.append(f"[{section}] {k} must be true or false without quotes (it is {v!r})")
    if not cfg.base_url.startswith(("http://", "https://")):
        out.append(f"[app] base_url must start with http:// or https:// (it is {cfg.base_url!r})")
    if not 1 <= cfg.port <= 65535:
        out.append(f"[app] port must be 1-65535 (it is {cfg.port})")
    for name, lo in (("review_days", 1), ("session_hours", 1), ("idle_minutes", 5), ("backup_keep", 1)):
        if getattr(cfg, name) < lo:
            out.append(f"[app] {name} must be at least {lo} (it is {getattr(cfg, name)})")
    if cfg.keyword_lookback_days < 1:
        out.append(f"[scan] keyword_lookback_days must be at least 1 (it is {cfg.keyword_lookback_days})")
    times = cfg.schedule_times if isinstance(cfg.schedule_times, list) else [cfg.schedule_times]
    bad = [t for t in times if not (isinstance(t, str) and re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", t))]
    if bad or not times:
        out.append(f"[scan] times must be a list of HH:MM times such as [\"06:30\", \"14:30\"] (it is {cfg.schedule_times!r})")
    sev = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
    unknown = [k for k in cfg.sla_days if k not in sev]
    if unknown:
        out.append(f"[scan.sla_days] unknown severity {', '.join(unknown)} (use {', '.join(sev)})")
    if any(v < 0 for v in cfg.sla_days.values()):
        out.append("[scan.sla_days] days cannot be negative")
    if cfg.send_when not in ("new", "always"):
        out.append(f"[email] send_when must be \"new\" or \"always\" (it is {cfg.send_when!r})")
    if cfg.min_severity not in sev:
        out.append(f"[email] min_severity must be one of {', '.join(sev)} (it is {cfg.min_severity!r})")
    if cfg.smtp_host and not 1 <= cfg.smtp_port <= 65535:
        out.append(f"[email] smtp_port must be 1-65535 (it is {cfg.smtp_port})")
    if cfg.smtp_host and not cfg.mail_to:
        out.append("[email] smtp_host is set but there is nobody in to = [...]")
    if cfg.ca_bundle and not Path(cfg.ca_bundle).is_file():
        out.append(f"[scan] ca_bundle names a file that does not exist: {cfg.ca_bundle}")
    if any("@" not in a for a in cfg.mail_to):
        out.append(f"[email] to has an entry that is not an email address: {[a for a in cfg.mail_to if '@' not in a]}")
    return out
