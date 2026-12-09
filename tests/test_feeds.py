import json
from pathlib import Path

from vunscan import db as dbm
from vunscan.config import Config
from vunscan.scanner import Scanner
from vunscan.sources import advisories as adv

FIX = Path(__file__).parent / "fixtures"
FEED = (FIX / "advisories-demo.xml").resolve().as_uri()


def setup(tmp_path, url=FEED):
    cfg = Config(data_dir=tmp_path, offline_fixtures=str(FIX))
    database = dbm.Database(cfg.db_path)
    now = dbm.now()
    with database.connect() as c:
        c.execute("DELETE FROM feeds")
        c.execute("INSERT INTO feeds (name, url, vendor, created_at) VALUES ('demo', ?, 'cisco', ?)", (url, now))
        c.execute("""INSERT INTO assets (name, vendor, model, version, identifiers, keywords, created_at, updated_at)
                     VALUES ('mds','Cisco','DS-C9132T-K9','9.4(2)',?, '[]', ?, ?)""",
                  (json.dumps(["o:cisco:nx-os", "h:cisco:mds_9132t"]), now, now))
        c.execute("""INSERT INTO assets (name, vendor, model, version, identifiers, keywords, created_at, updated_at)
                     VALUES ('ps','Dell','PowerStore','3.6',?, '[]', ?, ?)""", (json.dumps(["o:dell:powerstoreos"]), now, now))
    return cfg, database


def test_parse_rss():
    items = adv.parse((FIX / "advisories-demo.xml").read_bytes())
    assert len(items) == 3
    assert items[1]["cves"] == ["CVE-2099-2002", "CVE-2099-2003"]
    assert "<p>" not in items[0]["summary"]


def test_feed_matching_and_baseline(tmp_path):
    cfg, database = setup(tmp_path)
    res = Scanner(cfg, database).run(notify=False)
    assert res["status"] == "ok", res
    with database.connect() as c:
        rows = {r["guid"]: r for r in c.execute("SELECT * FROM advisories")}
    assert len(rows) == 3
    assert json.loads(rows["demo-nxos-1"]["asset_ids"]) != []          # NX-OS matches the MDS
    assert json.loads(rows["demo-webex-1"]["asset_ids"]) == []         # Webex matches nothing
    assert rows["demo-nxos-1"]["notified"] == 1                         # first read = baseline, no email flood
    assert res["advisories_new"] == []


def test_feed_failure_is_a_warning(tmp_path):
    # A vendor feed is extra information; NVD and KEV decide the findings. So an unreadable feed is
    # recorded (on the feed, the scan and in the email) but does not fail the scan.
    cfg, database = setup(tmp_path, url="file:///does/not/exist.xml")
    res = Scanner(cfg, database).run(notify=False)
    assert res["status"] == "ok" and any("Advisory feed" in w for w in res["warnings"])
    with database.connect() as c:
        assert c.execute("SELECT last_error FROM feeds").fetchone()[0]
