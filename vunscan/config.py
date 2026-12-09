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
    open_access: bool = False       # demo / lab only: anyone who types a name is an editor
    trusted_origins: list[str] = field(default_factory=list)  # extra Origin hosts for a reverse proxy
    # HTTPS: a certificate for the server's name, as a .pfx (with tls_password) or PEM files (cert + key).
    tls_cert: str = ""
    tls_key: str = ""
    tls_password: str = ""
    review_days: int = 180          # inventory rows nobody has checked for this long are flagged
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
        return p if p.is_absolute() else ROOT / p   # relative to the install folder, not the current directory


def load(path: str | os.PathLike | None = None) -> Config:
    path = Path(path or os.environ.get("VUNSCAN_CONFIG") or ROOT / "config.toml")
    cfg = Config(config_path=str(path))
    if not path.exists():
        return cfg
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8-sig"))   # utf-8-sig: PowerShell 5.1 writes a BOM
    except tomllib.TOMLDecodeError as e:   # a plain message for whoever edited the file in Notepad, not a traceback
        hint = " A Windows path needs single quotes: 'C:\\VunScan\\certs\\x.pfx'." if "escape" in str(e).lower() else ""
        raise SystemExit(f"{path} has a mistake: {e}.{hint}") from None
    except UnicodeDecodeError:
        raise SystemExit(f"{path} is not saved as UTF-8. In Notepad: File > Save As > Encoding: UTF-8.") from None
    app = raw.get("app", {})
    scan = raw.get("scan", {})
    mail = raw.get("email", {})
    cfg.app_name = app.get("name", cfg.app_name)
    cfg.base_url = app.get("base_url", cfg.base_url).rstrip("/")
    cfg.host = app.get("host", cfg.host)
    cfg.port = int(app.get("port", cfg.port))
    cfg.password = app.get("password", "")
    cfg.secret_key = app.get("secret_key", cfg.secret_key)
    cfg.open_access = bool(app.get("open_access", False))
    cfg.trusted_origins = list(app.get("trusted_origins", []))
    cfg.tls_cert = app.get("tls_cert", "")
    cfg.tls_key = app.get("tls_key", "")
    cfg.tls_password = app.get("tls_password", "") or os.environ.get("VUNSCAN_TLS_PASSWORD", "")
    cfg.review_days = int(app.get("review_days", cfg.review_days))
    cfg.backup_dir = app.get("backup_dir", "")
    cfg.backup_keep = int(app.get("backup_keep", cfg.backup_keep))
    if app.get("data_dir"):
        d = Path(app["data_dir"])
        cfg.data_dir = d if d.is_absolute() else ROOT / d
    cfg.schedule_times = scan.get("times", cfg.schedule_times)
    cfg.nvd_api_key = scan.get("nvd_api_key", "") or os.environ.get("NVD_API_KEY", "")
    cfg.proxy = scan.get("proxy", "")
    cfg.ca_bundle = scan.get("ca_bundle", "")
    cfg.use_kev = scan.get("use_kev", True)
    cfg.use_epss = scan.get("use_epss", True)
    cfg.self_monitor = scan.get("self_monitor", True)
    cfg.keyword_lookback_days = int(scan.get("keyword_lookback_days", 120))
    cfg.offline_fixtures = scan.get("offline_fixtures", "")
    cfg.cisco_client_id = scan.get("cisco_client_id", "") or os.environ.get("VUNSCAN_CISCO_CLIENT_ID", "")
    cfg.cisco_client_secret = scan.get("cisco_client_secret", "") or os.environ.get("VUNSCAN_CISCO_CLIENT_SECRET", "")
    cfg.sla_days.update({k.upper(): int(v) for k, v in scan.get("sla_days", {}).items()})
    cfg.smtp_host = mail.get("smtp_host", "")
    cfg.smtp_port = int(mail.get("smtp_port", 25))
    cfg.smtp_starttls = mail.get("starttls", False)
    cfg.smtp_ssl = mail.get("ssl", False)
    cfg.smtp_user = mail.get("username", "")
    cfg.smtp_password = mail.get("password", "") or os.environ.get("VUNSCAN_SMTP_PASSWORD", "")
    cfg.mail_from = mail.get("from", cfg.mail_from)
    to = mail.get("to", [])
    cfg.mail_to = [to] if isinstance(to, str) else list(to)   # a single address written as a string
    cfg.send_when = mail.get("send_when", "new")
    cfg.min_severity = mail.get("min_severity", "LOW").upper()
    return cfg
