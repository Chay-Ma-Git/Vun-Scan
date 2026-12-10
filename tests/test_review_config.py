"""Config and command line: plain errors, no silent fallbacks (findings from the install/CLI review)."""
import pytest

from vunscan.config import load


def write(tmp_path, text):
    p = tmp_path / "config.toml"
    p.write_text(text)
    return p


@pytest.mark.parametrize("text,needle", [
    ("[app]\nbase_url = 5\n", "base_url must be text"),
    ("[app]\ntrusted_origins = 'https://x.corp'\n", "trusted_origins must be a list"),
    ("[scan]\ntimes = '06:30'\n", "times must be a list"),
    ("[email]\nto = [1]\n", "to must be an address"),
    ("[app]\ndata_dir = \"D:\\backups\\new\"\n", "single quotes"),
])
def test_wrong_types_get_a_plain_message(tmp_path, text, needle):
    with pytest.raises(SystemExit) as e:
        load(write(tmp_path, text))
    assert needle in str(e.value)


def test_named_config_that_does_not_exist_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setenv("VUNSCAN_CONFIG", str(tmp_path / "missing" / "config.toml"))
    with pytest.raises(SystemExit) as e:
        load()
    assert "does not exist" in str(e.value)


def test_relative_paths_are_relative_to_the_config_file(tmp_path):
    cfg = load(write(tmp_path, "[app]\ndata_dir = 'data'\nbackup_dir = 'bk'\n"))
    assert cfg.data_dir == tmp_path / "data" and cfg.backup_path == tmp_path / "bk"


def test_check_skips_sources_turned_off_and_reports_the_database(tmp_path, capsys, monkeypatch):
    from vunscan import __main__ as cli
    from vunscan.sources.feeds import Feeds
    from vunscan import db as dbm
    monkeypatch.setattr(Feeds, "cves_for_keyword", lambda self, *a, **k: [])
    real = dbm.runtime
    monkeypatch.setattr(dbm, "runtime", lambda: {**real(), "warning": ""})   # CI's SQLite may carry a warning
    p = write(tmp_path, f"[app]\ndata_dir = '{tmp_path / 'd'}'\n[scan]\nuse_kev = false\nuse_epss = false\n")
    assert cli.main(["--config", str(p), "check"]) == 0
    out = capsys.readouterr().out
    assert "CISA KEV  off" in out and "integrity ok" in out and str(p) in out


def test_test_email_without_email_set_up_is_a_message_not_a_traceback(tmp_path, capsys):
    from vunscan import __main__ as cli
    p = write(tmp_path, f"[app]\ndata_dir = '{tmp_path / 'd'}'\n")
    assert cli.main(["--config", str(p), "test-email"]) == 1
    assert "email is not set up" in capsys.readouterr().err


def test_message_id_domain_from_a_display_name_address():
    from email.utils import parseaddr
    assert parseaddr("VunScan <vunscan@corp.local>")[1].rpartition("@")[2] == "corp.local"
