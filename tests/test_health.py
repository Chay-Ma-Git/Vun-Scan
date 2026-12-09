"""/healthz is what Site24x7 (or any monitor) watches: 200 only when VunScan is really working."""
import warnings
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from vunscan import db as dbm, health
from vunscan.config import Config
from vunscan.web import create_app

warnings.filterwarnings("ignore", category=DeprecationWarning)
NOW = datetime.now().astimezone()


def scan(database, status, started_hours_ago=1, finished=True):
    start = NOW - timedelta(hours=started_hours_ago)
    with database.connect() as c:
        c.execute("INSERT INTO scans (started_at, finished_at, trigger, status) VALUES (?,?,?,?)",
                  (start.isoformat(), (start + timedelta(minutes=5)).isoformat() if finished else None, "schedule", status))


@pytest.fixture
def setup(tmp_path):
    cfg = Config(data_dir=tmp_path, secret_key="x" * 40, password="pw")
    client = TestClient(create_app(cfg))              # no login: monitors don't have one
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "vunscan-20990101-063000.db").write_bytes(b"")   # a fresh daily backup
    return dbm.Database(cfg.db_path), client


@pytest.mark.parametrize("history,problems", [
    ([], ["never_scanned"]),
    ([("ok", 2)], []),
    ([("ok", 30)], ["scan_overdue"]),                                        # the scheduled task stopped
    ([("ok", 10), ("failed", 1)], ["last_scan_failed"]),
    ([("failed", 30), ("failed", 1)], ["last_scan_failed", "scan_overdue"]),
    ([("ok", 2), ("ok_email_failed", 1)], ["email_failing"]),                # digests silently not arriving
    ([("ok", 10), ("running", 5)], ["scan_stuck"]),
    ([("ok", 2), ("running", 0.2)], []),                                     # a scan in progress is fine
])
def test_healthz_reports_what_is_wrong(setup, history, problems):
    database, client = setup
    for status, ago in history:
        scan(database, status, ago, finished=status != "running")
    r = client.get("/healthz")
    assert r.json()["problems"] == problems
    if problems:
        assert r.status_code == 503 and r.json()["status"] == "VUNSCAN_PROBLEM"
    else:
        assert r.status_code == 200 and r.json()["status"] == "VUNSCAN_OK"
    assert r.headers["cache-control"] == "no-store"


def test_unreadable_database_is_a_problem(tmp_path):
    db_dir = tmp_path / "db-is-a-folder"
    (db_dir / "x").mkdir(parents=True)
    broken = dbm.Database.__new__(dbm.Database)
    broken.path = db_dir                                 # sqlite cannot open a directory
    assert health.check(broken)["problems"] == ["database_unavailable"]


def test_sidebar_shows_the_same_problem(setup):
    database, client = setup
    scan(database, "ok", 2)
    scan(database, "ok_email_failed", 1)
    client.post("/login", data={"name": "admin", "password": "pw"}, headers={"origin": "http://testserver"})
    page = client.get("/").text
    assert "Email failing" in page and "Email is not being sent" in page


def test_missing_backup_and_expiring_certificate_are_reported(tmp_path):
    database = dbm.Database(tmp_path / "vunscan.db")
    scan(database, "ok", 2)
    h = health.check(database, backup_dir=tmp_path / "backups", cert_days=200)
    assert h["problems"] == ["backup_missing"]
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "vunscan-20990101-063000.db").write_bytes(b"")
    assert health.check(database, backup_dir=tmp_path / "backups", cert_days=200)["ok"]
    assert health.check(database, backup_dir=tmp_path / "backups", cert_days=12)["problems"] == ["cert_expiring"]
