"""The team's maintenance-area categories: presets, the upgrade from the old names, import and the template."""
import io
import json
import sqlite3

import openpyxl

from vunscan import db as dbm, importer, presets
from vunscan.statuses import CATEGORIES, LEGACY_CATEGORIES, known_category


def test_every_preset_uses_a_known_category():
    assert [p["key"] for p in presets.PRESETS if p["category"] not in CATEGORIES] == []


def test_old_and_loosely_typed_names_are_understood():
    assert known_category("SAN switch") == "Network - SAN Switching"
    assert known_category("compute – fabric infrastructure") == "Compute - Fabric Infrastructure"
    assert known_category("Network-SAN Switching") == "Network - SAN Switching"
    assert known_category("Toasters") == ""


def test_upgrade_moves_old_categories_to_the_new_ones(tmp_path):
    path = tmp_path / "v.db"
    d = dbm.Database(path)                     # current schema, then pretend it is a version-3 database
    with d.connect() as c:
        for name, cat, preset in [("FI", "Compute", "cisco-ucs-fi"), ("C240", "Compute", "cisco-ucs-c"),
                                  ("Odd", "Compute", ""), ("MDS", "SAN switch", "cisco-mds"), ("GPU", "GPU / AI", "")]:
            c.execute("""INSERT INTO assets (name, category, vendor, model, identifiers, keywords, preset,
                         created_at, updated_at) VALUES (?,?,'v','m','[]','["x"]',?,?,?)""",
                      (name, cat, preset, dbm.now(), dbm.now()))
        c.execute("""INSERT INTO products (key, label, category, created_at) VALUES ('custom-x','X','Backup',?)""",
                  (dbm.now(),))
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 3")
    raw.commit()
    raw.close()
    d = dbm.Database(path)
    with d.connect() as c:
        got = dict(c.execute("SELECT name, category FROM assets").fetchall())
        prod = c.execute("SELECT category FROM products WHERE key='custom-x'").fetchone()[0]
    assert got == {"FI": "Compute - Fabric Infrastructure", "C240": "Compute - Rack Servers",
                   "Odd": "Compute - Rack Servers", "MDS": "Network - SAN Switching", "GPU": "GPU / AI"}
    assert prod == "Backup - Software"


def test_old_spreadsheets_still_import(tmp_path):
    d = dbm.Database(tmp_path / "v.db")
    data = b"name,category,vendor,model,version\nMDS,SAN switch,Cisco,DS-C9132T-K9,9.4(2)\n"
    p = importer.plan(d, "inv.csv", data)
    assert p.rows[0].values["category"] == "Network - SAN Switching"
    assert not any("category" in n for n in p.rows[0].notes)


def test_template_drop_down_lists_every_category():
    """A typed-in list is limited to 255 characters in Excel; the names exceed it, so it reads a sheet."""
    assert len(",".join(CATEGORIES)) > 255
    wb = openpyxl.load_workbook(io.BytesIO(importer.workbook(importer.EXAMPLES, examples=True)))
    lists = wb["Lists"]
    assert lists.sheet_state == "hidden"
    assert [r[0] for r in lists.iter_rows(values_only=True)] == CATEGORIES
    rules = wb.worksheets[0].data_validations.dataValidation
    assert any(r.type == "list" and r.formula1 == f"Lists!$A$1:$A${len(CATEGORIES)}" for r in rules)
    assert set(LEGACY_CATEGORIES.values()) <= set(CATEGORIES)
    # and the template still imports (the hidden sheet is not mistaken for the data)
    headers, rows, kind, notes = importer.read("t.xlsx", importer.workbook(importer.EXAMPLES, examples=True))
    assert "vendor" in [h.lower() for h in headers] and rows


# Model text as it appears in real inventories -> the product it should be recognised as.
GUESSES = [
    ("Cisco", "UCSC-C240-M6SX", "cisco-ucs-c"), ("Cisco", "UCSC-C220-M7S", "cisco-ucs-c"),
    ("HPE", "ProLiant DL360 Gen9", "hpe-ilo4"), ("HPE", "ProLiant DL380 Gen10 Plus", "hpe-ilo5"),
    ("HPE", "ProLiant DL380 Gen11", "hpe-ilo6"), ("Dell", "PowerEdge R740xd", "dell-idrac9"),
    ("Dell", "PowerEdge R6515", "dell-idrac9"), ("Dell", "PowerEdge XE9680", "dell-idrac9"),
    ("Dell", "PowerEdge R730", "dell-idrac8"), ("Dell", "PowerEdge R770", "dell-idrac10"),
    ("Cisco", "UCSX-210C-M7", "cisco-ucsx-node"), ("Cisco", "UCSX-S9108-100G", "cisco-ucsx-fi"),
    ("Cisco", "UCS-FI-6454", "cisco-ucs-fi"), ("Cisco", "UCSX-I-9108-100G IFM", "cisco-ucs-fi"),
    ("Dell EMC", "Powerstore 500T", "dell-powerstore"), ("Dell EMC", "Unity XT 480", "dell-unity"),
    ("Dell EMC", "VNX5300", "dell-vnx"), ("Dell", "CX4-480", "dell-vnx"),
    ("Synology", "DS1821+", "synology-dsm"), ("QNAP", "TS-h1886XU", "qnap-quts-hero"), ("QNAP", "TS-873A", "qnap-qts"),
    ("Cisco", "DS-C9132T-K9", "cisco-mds"), ("Brocade", "G620", "brocade-fos"),
    ("VMware", "ESXi", "vmware-esxi"), ("VMware", "vSAN 8", "vmware-vsan"), ("VMware", "VMware Tools", "vmware-tools"),
    ("Microsoft", "Windows Server 2022", "win2022"), ("Microsoft", "Windows Server 2025 template", "win2025"),
    ("Microsoft", "Hyper-V Server 2019", "win2019"),
    ("Omnissa", "Horizon Client for Windows", "horizon-client"), ("VMware", "Horizon Connection Server", "horizon"),
    ("Omnissa", "UAG", "uag"), ("VMware", "App Volumes Manager", "app-volumes"), ("VMware", "DEM Agent", "dem"),
    ("Dell", "PPDM", "dell-ppdm"), ("Rubrik", "r6410", "rubrik"), ("Dell EMC", "Data Domain DD6900", "dell-datadomain"),
    ("Dell", "PowerProtect DD9400", "dell-datadomain"), ("Dell EMC", "IDPA DP4400", "dell-idpa"), ("HPE", "Zerto", "zerto"),
    ("Nasuni", "NMC", "nasuni-nmc"), ("", "NVM Filer on Hyper-V Server 2019 (build 17763)", "nasuni"),
    ("", "NVM Filer on VMware ESX 8.0.3 (build 24784735)", "nasuni"), ("JAM Software", "SpaceObServer", "spaceobserver"),
    ("Cisco", "Intersight Assist", "cisco-intersight"), ("Dell EMC", "ESRS", "dell-scg"),
    ("VMware", "vRealize Operations", "vmware-aria-ops"),
    ("Microsoft", "SQL Server 2022", None), ("HP", "ProLiant", None), ("NVIDIA", "DGX", None),
]


def test_models_are_recognised_as_the_right_product():
    got = [(v, m, (presets.guess(v, m) or {}).get("key")) for v, m, _ in GUESSES]
    assert [g for g, (_, _, want) in zip(got, GUESSES) if g[2] != want] == []


def test_preset_keys_are_unique_and_identifiers_parse():
    from vunscan import cpe
    keys = [p["key"] for p in presets.PRESETS]
    assert len(keys) == len(set(keys))
    for p in presets.PRESETS:
        assert p["identifiers"] or p["keywords"], p["key"]
        for i in presets.expand(p, "x", "1.0", ""):
            cpe.Identity.parse(i)


def test_upgrade_fixes_identifiers_nvd_never_used(tmp_path):
    """Unity was watched as o:dell:unity_operating_environment, a name with no CVEs in NVD (it is a:...)."""
    path = tmp_path / "v.db"
    d = dbm.Database(path)
    with d.connect() as c:
        c.execute("""INSERT INTO assets (name, category, vendor, model, version, identifiers, keywords, preset,
                     created_at, updated_at) VALUES ('U','Storage - Unified Arrays','Dell','Unity 380','5.4.0.0.5.094',?,?,
                     'dell-unity',?,?)""",
                  (json.dumps(["o:dell:unity_operating_environment@5.4.0.0.5.094", "a:custom:thing@1"]),
                   json.dumps(["Dell Unity"]), dbm.now(), dbm.now()))
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA user_version = 4")
    raw.commit()
    raw.close()
    with dbm.Database(path).connect() as c:
        idents = json.loads(c.execute("SELECT identifiers FROM assets").fetchone()[0])
    assert "o:dell:unity_operating_environment@5.4.0.0.5.094" not in idents
    assert "a:dell:unity_operating_environment@5.4.0.0.5.094" in idents
    assert "a:custom:thing@1" in idents                       # the team's own additions stay


def test_online_keyword_search_is_an_exact_phrase(monkeypatch):
    """Without keywordExactMatch NVD wants each word anywhere: "Secure Connect Gateway" matched Istio CVEs."""
    from datetime import datetime, timedelta, timezone
    from vunscan.config import Config
    from vunscan.sources.feeds import Feeds
    sent = []
    f = Feeds(Config())
    monkeypatch.setattr(f, "_nvd_get", lambda url, params, **kw: sent.append(dict(params)) or {"vulnerabilities": []})
    f.cves_for_keyword("Secure Connect Gateway", datetime.now(timezone.utc) - timedelta(days=1))
    assert sent and all(p["keywordSearch"] == "Secure Connect Gateway" and "keywordExactMatch" in p for p in sent)
