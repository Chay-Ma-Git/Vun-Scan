"""Line-review round 2: reproductions."""
import json
import re

import pytest

from vunscan import cpe, fixes, importer, presets, names, catalog, db as dbm
from vunscan.config import Config
from tests.test_accounts import site, sign_in, O  # noqa: F401
from tests.test_import import database  # noqa: F401

NVD = json.load(open(__import__("pathlib").Path(__file__).parent / "fixtures" / "review-nvd-records.json"))


def _cve(fn, cid):
    for it in NVD[fn]["vulnerabilities"]:
        if it["cve"]["id"] == cid:
            return it["cve"]


def _desc(c):
    return next(d["value"] for d in c["descriptions"] if d["lang"] == "en")


# 1 ---- fixes.state: "Likely not affected" for versions the vendor text itself lists as affected
@pytest.mark.parametrize("cid,version", [("CVE-2022-42475", "7.2.1"), ("CVE-2023-25610", "7.2.2"),
                                          ("CVE-2023-46715", "7.4.1")])
def test_newer_state_for_affected_fortios(cid, version):
    c = _cve("o_fortinet_fortios.json", cid)
    row = {"fixed_in": "", "description": _desc(c), "matched": "", "configurations": ""}   # keyword match
    st = fixes.state(row, version)
    print(cid, version, st["code"], st["label"], "|", st["detail"])
    assert st["code"] != "newer"


# 2 ---- fixes.state: "Likely fixed already" ignores the build (SDP)
def test_already_ignores_build():
    c = _cve("a_zohocorp_manageengine_servicedesk_plus.json", "CVE-2020-6843")
    row = {"fixed_in": "", "description": _desc(c), "matched": "", "configurations": ""}
    st = fixes.state(row, "11.0")          # the asset runs 11.0 build 11007: the vulnerable build
    print(st["code"], st["label"], "|", st["detail"])
    assert st["code"] != "already"


# 3 ---- importer: "iLO 5 2.72" becomes version "5 2.72", which compares above every fix
def test_prefix_with_generation_number(database):
    p = importer.plan(database, "x.csv", b"Vendor,Model,Version\nHPE,ProLiant DL380 Gen10,iLO 5 2.72\n")
    r = p.rows[0]
    print(r.values["version"], r.notes)
    assert r.values["version"] == "2.72"


# 4 ---- importer: "checked as" note misses UniFi OS vs Network
def test_checked_as_note_unifi(database):
    p = importer.plan(database, "x.csv", b"Vendor,Model,Version\nUbiquiti,UniFi Network Application,UniFi OS 4.3.6\n")
    r = p.rows[0]
    print(r.values["_preset"], r.values["version"], r.notes)
    assert any("checked as" in n for n in r.notes)


# 5 ---- presets.guess swallows other products
@pytest.mark.parametrize("vendor,model,wrong", [
    ("Fortinet", "FortiManager 400G", "fortios"), ("Fortinet", "FortiAnalyzer 1000F", "fortios"),
    ("Fortinet", "FortiSwitch 448E", "fortios"), ("Fortinet", "FortiWeb 1000F", "fortios"),
    ("Palo Alto Networks", "Cortex XDR Agent", "panos"), ("Palo Alto Networks", "GlobalProtect app", "panos"),
    ("Ubiquiti", "EdgeRouter 4", "unifi-os"), ("Ubiquiti", "UniFi Switch USW-Pro-24", "unifi-os"),
    ("Ubiquiti", "UniFi Network Video Recorder", "unifi-network"),
    ("ManageEngine", "SDP MSP", "sdp"),
    ("Netgear", "Community switch", "dell-unity"), ("Arbor", "DDoS appliance", "dell-datadomain"),
])
def test_guess_swallows(vendor, model, wrong):
    p = presets.guess(vendor, model)
    print(vendor, model, "->", p and p["key"])
    assert (p and p["key"]) != wrong


# 6 ---- PAN-OS hotfix written as the preset's hint says ("11.1.2-h3") never matches NVD's listed hotfixes
def test_panos_hint_format_misses_cve_2024_3400():
    c = _cve("o_paloaltonetworks_pan-os.json", "CVE-2024-3400")
    ids = [cpe.Identity.parse(i) for i in presets.expand(presets.BY_KEY["panos"], "PA-3220", "11.1.2-h1", "")]
    res = cpe.evaluate(c["configurations"], ids)
    print("version 11.1.2-h1 ->", res)
    assert res.matched


# 7 ---- SDP: an import's Build column does not reach the field that is matched
def test_sdp_build_column(database):
    p = importer.plan(database, "x.csv", b"Vendor,Model,Version,Build\nZoho ManageEngine,ServiceDesk Plus,14.8,14810\n")
    v = p.rows[0].values
    print(v["_preset"], repr(v["version"]), repr(v["version_update"]), repr(v["build"]))
    assert v["version_update"] == "14810"


# 8 ---- edit form and import keep an update level for products without one (quick add drops it)
def test_edit_keeps_stray_update(site):
    app, database = site
    ad = sign_in(app, "admin", "first-admin-pw")
    r = ad.post("/assets", data={"name": "fw", "vendor": "Palo Alto Networks", "model": "PA-3220", "version": "11.1.2",
                                 "version_update": "11.1.2", "identifiers": "o:paloaltonetworks:pan-os",
                                 "preset": "panos", "quantity": "1", "active": "1"}, headers=O, follow_redirects=False)
    # the version typed again as its update is refused with a reason, not stored (it would hide matches)
    assert r.status_code == 400 and "not the version again" in r.text
    with database.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM assets WHERE name='fw'").fetchone()[0] == 0


# 9 ---- the "need a check" banner count and the list it links to disagree (VunScan's own row)
def test_unchecked_count_vs_list(site):
    from vunscan import selfcheck
    app, database = site
    ad = sign_in(app, "admin", "first-admin-pw")
    with database.connect() as c:
        selfcheck.ensure_asset(c)
        c.execute("""INSERT INTO assets (name, category, vendor, model, version, identifiers, keywords, updated_at, created_at)
                     VALUES ('A','Other','x','y','1','[]','["x"]','2020','2020')""")
    banner = ad.get("/assets").text
    n = re.search(r"<strong>(\d+) asset group", banner).group(1)
    listed = ad.get("/assets?unchecked=1").text.count('class="cell-title"')
    print("banner:", n, "listed:", listed)
    assert int(n) == listed


# 10 ---- from_text is quadratic in a run of digits
def test_from_text_speed():
    import time
    t = time.time()
    fixes.from_text("1." + "1" * 4000)
    print("4000 chars:", round(time.time() - t, 3), "s")
    assert time.time() - t < 0.1


def test_panos_controls_and_stray_update():
    from vunscan.scanner import asset_identities
    c = _cve("o_paloaltonetworks_pan-os.json", "CVE-2024-3400")
    def m(version, update):
        a = {"identifiers": json.dumps(["o:paloaltonetworks:pan-os"]), "version": version, "version_update": update}
        return cpe.evaluate(c["configurations"], asset_identities(a))
    for v, u in [("11.1.2", ""), ("11.1.2", "h1"), ("11.1.2-h1", ""), ("11.1.2", "11.1.2"), ("11.1.2-h3", "")]:
        r = m(v, u)
        print(f"version={v!r} update={u!r} -> matched={r.matched} confidence={r.confidence}")
    assert m("11.1.2", "11.1.2").matched


def test_quick_add_panos_drops_hotfix(site):
    app, database = site
    ad = sign_in(app, "admin", "first-admin-pw")
    r = ad.post("/api/assets/quick", json={"product": "panos", "model": "PA-3220", "version": "11.1.2",
                                           "version_update": "h1"}, headers=O)
    with database.connect() as c:
        a = c.execute("SELECT version, version_update FROM assets WHERE id=?", (r.json()["id"],)).fetchone()
    print("hint:", presets.BY_KEY["panos"]["version_hint"], "| stored:", dict(a))
    assert a["version_update"] == "h1"


def test_import_id_update_model_change_keeps_old_identifiers(database):
    p = importer.plan(database, "x.csv", b"Vendor,Model,Version\nCisco,DS-C9132T-K9,9.4(2)\n")
    importer.apply(database, p)
    with database.connect() as c:
        aid = c.execute("SELECT id FROM assets").fetchone()[0]
    p = importer.plan(database, "x.csv", f"id,Vendor,Model,Version\n{aid},Fortinet,FortiGate 100F,7.4.3\n".encode())
    importer.apply(database, p)
    with database.connect() as c:
        a = dict(c.execute("SELECT vendor, model, version, preset, identifiers, keywords FROM assets").fetchone())
    print(a)
    assert "fortinet" in a["identifiers"]
