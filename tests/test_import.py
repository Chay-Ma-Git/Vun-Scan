"""Inventory import against the files people really produce.

Excel itself cannot run in CI, so the "typed in a spreadsheet" cases are made two ways: openpyxl writes cells
with the types Excel stores (numbers, dates), and, where LibreOffice is installed, a CSV is opened and re-saved
by a real spreadsheet engine (auto-conversion on), the same path a file takes through Excel.
"""
import csv
import io
import json
import re
import shutil
import subprocess
import warnings
import zipfile
from datetime import date, datetime
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient

from vunscan import db as dbm, importer
from vunscan.config import Config
from vunscan.web import create_app

warnings.filterwarnings("ignore", category=DeprecationWarning)
ROOT = Path(__file__).parent.parent
O = {"origin": "http://testserver"}


@pytest.fixture
def database(tmp_path):
    return dbm.Database(Config(data_dir=tmp_path).db_path)


def xlsx(rows, sheet="Inventory", before=()):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = sheet
    for r in before:
        ws.append(r)
    for r in rows:
        ws.append(r)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def by_line(plan):
    return {r.line: r for r in plan.rows}


def assets(database):
    with database.connect() as c:
        return [dict(r) for r in c.execute("SELECT * FROM assets ORDER BY id")]


# ---------------------------------------------------------------- the formats Excel writes

def test_sample_csv_still_imports_with_presets(database):
    p = importer.plan(database, "inventory-sample.csv", (ROOT / "inventory-sample.csv").read_bytes())
    assert p.count("error") == 0
    added, updated = importer.apply(database, p)
    assert added >= 20 and updated == 0
    mds = next(a for a in assets(database) if a["model"] == "DS-C9132T-K9")
    assert set(json.loads(mds["identifiers"])) == {"o:cisco:nx-os", "h:cisco:mds_9132t"} and mds["quantity"] == 8


@pytest.mark.parametrize("encoding,delim,bom", [("utf-8", ",", True), ("utf-8", ",", False),
                                               ("cp1252", ",", False), ("cp1252", ";", False), ("utf-16", "\t", False)])
def test_csv_variants_excel_saves(database, encoding, delim, bom):
    """CSV UTF-8 (BOM), plain CSV in the Windows code page, semicolons (decimal-comma locales), Unicode text (tabs)."""
    text = delim.join(["Name", "Vendor", "Model", "Qty", "Version", "Location"]) + "\r\n" + \
        delim.join(["MDS A", "Cisco", "DS-C9132T-K9", "8", "9.4(2)", "Zürich"]) + "\r\n"
    data = (b"\xef\xbb\xbf" if bom else b"") + text.encode(encoding)
    p = importer.plan(database, "inv.csv", data)
    r = p.rows[0]
    assert r.action == "add", r.errors
    assert (r.values["location"], r.values["quantity"], r.values["version"]) == ("Zürich", 8, "9.4(2)")


def test_xlsx_with_title_rows_aliases_and_typed_cells(database):
    data = xlsx([["Hostname", "Manufacturer", "Model Number", "Qty", "Firmware", "Warranty", "Serial Number"],
                 ["esx", "VMware", "ESXi", 24.0, 8.0, datetime(2027, 6, 30), "S1"],          # numbers and a real date
                 ["mds", "Cisco", "DS-C9132T-K9", "1,000", "9.4(2)", "30/06/2027", "S2"],
                 ["odd", "Cisco", "UCSC-C240-M6SX", 1, datetime(2026, 2, 1), None, "S3"]],  # "1-2" typed: Excel made a date
                before=[["Data centre inventory"], []])
    p = importer.plan(database, "inv.xlsx", data)
    rows = by_line(p)
    assert p.ignored_columns == ["Serial Number"] and "serial_number" not in p.columns
    assert any("row 3" in n for n in p.file_notes)                       # headers below a title row
    assert rows[4].values["quantity"] == 24 and rows[4].values["warranty_end"] == "2027-06-30"
    assert rows[4].values["version"] == "8" and any("trailing zeros" in n for n in rows[4].notes)
    assert rows[5].values["quantity"] == 1000 and rows[5].values["warranty_end"] == "2027-06-30"
    assert rows[6].action == "error" and "turned it into a date" in rows[6].errors[0]


def test_first_sheet_with_inventory_columns_is_used(database):
    wb = openpyxl.Workbook()
    wb.active.title = "Cover"
    wb.active.append(["Read me first"])
    inv = wb.create_sheet("Servers")
    inv.append(["Vendor", "Model", "Version"])
    inv.append(["Cisco", "DS-C9132T-K9", "9.4(2)"])
    buf = io.BytesIO()
    wb.save(buf)
    p = importer.plan(database, "inv.xlsx", buf.getvalue())
    assert p.rows[0].action == "add" and any("Servers" in n for n in p.file_notes)


@pytest.mark.parametrize("value,expected,error", [
    ("2027-06-30", "2027-06-30", None), ("30/06/2027", "2027-06-30", None), ("06/30/2027", "2027-06-30", None),
    ("31-Dec-2026", "2026-12-31", None), ("46022", "2025-12-31", None),
    ("05/06/2027", None, "could be"), ("31/02/2027", None, "not a real date"), ("soon", None, "not a date"),
])
def test_dates(value, expected, error):
    got, err = importer._date(value)
    assert got == expected and (err is None if error is None else error in err)


@pytest.mark.parametrize("value,expected", [("", 1), ("12", 12), ("1,000", 1000), ("1.000", 1000), ("2,0", 2),
                                            ("1 000", 1000), (8.0, 8)])
def test_quantities(value, expected):
    assert importer._quantity(value) == (expected, None)


@pytest.mark.parametrize("value", ["abc", "0", "-3", "2.5", "5000000"])
def test_bad_quantities_are_errors(value):
    assert importer._quantity(value)[1]


# ---------------------------------------------------------------- whole-file problems say what to do

@pytest.mark.parametrize("name,data,says", [
    ("inv.xls", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 100, "Excel Workbook (.xlsx)"),
    ("inv.csv", b"", "empty"),
    ("inv.csv", b"Serial,Rack\nA,1\n", "No Vendor or Model column"),
    ("inv.csv", b"Vendor,Model\n", "no rows"),
    ("inv.xlsx", b"PK\x03\x04 not really a zip", "not a valid .xlsx"),
    ("inv.csv", b"x" * (importer.MAX_BYTES + 1), "limit"),
])
def test_unreadable_files_explain_themselves(database, name, data, says):
    with pytest.raises(importer.ImportError_, match=re.escape(says)):
        importer.plan(database, name, data)


def test_zip_bomb_is_refused_before_unzipping(database):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/worksheets/sheet1.xml", b"\0" * (importer.MAX_UNZIPPED + 1))
    assert len(buf.getvalue()) < importer.MAX_BYTES
    with pytest.raises(importer.ImportError_, match="unpacks to more than"):
        importer.plan(database, "bomb.xlsx", buf.getvalue())


def test_xml_entities_are_not_expanded(database):
    """A workbook with an entity-expansion payload must fail safely (defusedxml), not hang or eat memory."""
    good = xlsx([["Vendor", "Model"], ["Cisco", "DS-C9132T-K9"]])
    src = zipfile.ZipFile(io.BytesIO(good))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for i in src.infolist():
            body = src.read(i.filename)
            if i.filename == "xl/worksheets/sheet1.xml":
                assert b"Cisco" in body
                body = (b'<?xml version="1.0"?><!DOCTYPE worksheet [<!ENTITY a "aaaaaaaaaa">'
                        b'<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
                        + body.replace(b"Cisco", b"&c;"))
            z.writestr(i, body)
    with pytest.raises(importer.ImportError_, match="could not be read"):
        importer.plan(database, "evil.xlsx", out.getvalue())


# ---------------------------------------------------------------- rows: merge, update, never duplicate

def test_rows_merge_and_reimport_updates_instead_of_duplicating(database):
    data = b"Vendor,Model,Version,Qty,Owner\nCisco,DS-C9132T-K9,9.4(2),4,Net\nCisco,DS-C9132T-K9,9.4(2),4,\n,,,,\n"
    p = importer.plan(database, "a.csv", data)
    assert [r.action for r in p.rows] == ["add", "merge"]
    importer.apply(database, p)
    assert [(a["quantity"], a["owner"]) for a in assets(database)] == [(8, "Net")]
    # the same file again: one update, still one group; a blank cell does not erase the owner
    p2 = importer.plan(database, "a.csv", data)
    assert [r.action for r in p2.rows] == ["update", "merge"]
    assert importer.apply(database, p2) == (0, 1)
    assert [(a["quantity"], a["owner"]) for a in assets(database)] == [(8, "Net")]


def test_update_never_blanks_columns_the_file_does_not_have(database):
    importer.apply(database, importer.plan(database, "a.csv",
                   b"Vendor,Model,Version,Qty,Owner,Location,Warranty_end\nCisco,DS-C9132T-K9,9.4(2),4,Net,DC1,2027-01-01\n"))
    aid = assets(database)[0]["id"]
    importer.apply(database, importer.plan(database, "b.csv", f"id,Vendor,Model,Version\n{aid},Cisco,DS-C9132T-K9,9.4(3)\n".encode()))
    a = assets(database)[0]
    assert (a["version"], a["quantity"], a["owner"], a["location"], a["warranty_end"]) == ("9.4(3)", 4, "Net", "DC1", "2027-01-01")


def test_hand_set_identifiers_survive_an_update(database):
    importer.apply(database, importer.plan(database, "a.csv", b"Vendor,Model,Version\nCisco,DS-C9132T-K9,9.4(2)\n"))
    with database.connect() as c:
        c.execute("UPDATE assets SET identifiers=?", (json.dumps(["o:cisco:nx-os"]),))
    aid = assets(database)[0]["id"]
    importer.apply(database, importer.plan(database, "b.csv", f"id,Vendor,Model,Version\n{aid},Cisco,DS-C9132T-K9,9.4(3)\n".encode()))
    assert json.loads(assets(database)[0]["identifiers"]) == ["o:cisco:nx-os"]


def test_unknown_id_and_unknown_product_are_row_errors(database):
    p = importer.plan(database, "a.csv", b"id,Vendor,Model\n999,Cisco,DS-C9132T-K9\n,Acme,Widget 9000\n")
    assert [r.action for r in p.rows] == ["error", "error"]
    assert "not in the inventory" in p.rows[0].errors[0] and "Add…\u00a0›\u00a0Asset" in p.rows[1].errors[0]
    assert importer.apply(database, p) == (0, 0)


def test_export_workbook_round_trip(database):
    importer.apply(database, importer.plan(database, "s.csv", (ROOT / "inventory-sample.csv").read_bytes()))
    with database.connect() as c:
        c.execute("UPDATE assets SET version='7.10', warranty_end='2027-06-30' WHERE id=1")
        rows = [dict(a) for a in c.execute("SELECT * FROM assets")]
    data = importer.workbook(rows, examples=False)
    ws = openpyxl.load_workbook(io.BytesIO(data))["Inventory"]
    head = [c.value for c in ws[1]]
    assert head == importer.COLUMNS
    assert ws.cell(row=2, column=head.index("version") + 1).number_format == "@"         # Text: typing 7.10 stays 7.10
    p = importer.plan(database, "export.xlsx", data)
    assert {r.action for r in p.rows} == {"update"} and len(p.rows) == len(rows)
    first = next(r for r in p.rows if r.target == 1)
    assert first.values["version"] == "7.10" and first.values["warranty_end"] == "2027-06-30"
    importer.apply(database, p)
    assert len(assets(database)) == len(rows)


def test_template_explains_every_column():
    wb = openpyxl.load_workbook(io.BytesIO(importer.workbook(importer.EXAMPLES, examples=True)))
    assert wb.sheetnames == ["Inventory", "How to fill in", "Lists"]   # Lists: hidden, feeds the drop-down
    explained = {r[0].value for r in wb["How to fill in"].iter_rows(min_row=2) if r[0].value}
    assert explained == set(importer.COLUMNS)
    assert wb["Inventory"].data_validations.dataValidation                                 # category drop-down, quantity


@pytest.mark.skipif(not shutil.which("soffice"), reason="LibreOffice not installed")
def test_files_resaved_by_a_spreadsheet_app(database, tmp_path):
    """Typed CSV -> opened by a real spreadsheet engine with auto-conversion -> saved as .xlsx and as a
    Windows-encoded, semicolon CSV. Both must import the same, and the zero it dropped must be flagged."""
    (tmp_path / "typed.csv").write_text("Name,Vendor,Model,Qty,Version,Location\n"
                                        "nas,Nasuni,Edge Filer,3,7.10,Zürich\nmds,Cisco,DS-C9132T-K9,8,9.4(2),DC1\n")
    run = lambda *a: subprocess.run(["soffice", "--headless", *a], cwd=tmp_path, capture_output=True, timeout=120)
    run("--infilter=CSV:44,34,76,1,,1033,false,false,true", "--convert-to", "xlsx", "typed.csv")
    run("--convert-to", "csv:Text - txt - csv (StarCalc):59,34,1252", "--outdir", "semi", "typed.xlsx")
    for f in (tmp_path / "typed.xlsx", tmp_path / "semi" / "typed.csv"):
        p = importer.plan(database, f.name, f.read_bytes())
        nas, mds = p.rows
        assert nas.values["location"] == "Zürich" and mds.values["version"] == "9.4(2)", f
        assert nas.values["version"] == "7.1" and any("trailing zeros" in n for n in nas.notes), f   # what Excel does too


# ---------------------------------------------------------------- the web flow: preview first, then save

@pytest.fixture
def client(tmp_path):
    c = TestClient(create_app(Config(data_dir=tmp_path, secret_key="x" * 40, password="pw")))
    c.post("/login", data={"name": "admin", "password": "pw"}, headers=O, follow_redirects=False)
    return c


def test_web_preview_saves_nothing_until_confirmed(client):
    data = b"Vendor,Model,Version,Qty\nCisco,DS-C9132T-K9,9.4(2),8\nAcme,Widget,1,1\n"
    r = client.post("/assets/import", files={"file": ("inv.csv", data, "text/csv")}, headers=O)
    assert r.status_code == 200 and "Check the import" in r.text and "Fix needed" in r.text and "Add 1 Asset Group" in r.text
    assert "DS-C9132T-K9" not in client.get("/assets.csv").text                       # nothing saved yet
    token = re.search(r'name="token" value="([^"]+)"', r.text)[1]
    r = client.post("/assets/import/confirm", data={"token": token}, headers=O, follow_redirects=False)
    assert r.status_code == 303 and "imported=1" in r.headers["location"]
    assert "DS-C9132T-K9" in client.get("/assets.csv").text
    r = client.post("/assets/import/confirm", data={"token": token}, headers=O, follow_redirects=False)
    assert "import_expired" in r.headers["location"]                                  # a token works once


def test_web_unreadable_file_shows_what_to_do(client):
    r = client.post("/assets/import", files={"file": ("old.xls", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 50, "application/vnd.ms-excel")}, headers=O)
    assert r.status_code == 200 and "Nothing was imported" in r.text and "Excel Workbook (.xlsx)" in r.text


def test_web_template_and_export_download(client):
    for url in ("/assets/template.xlsx", "/assets.xlsx"):
        r = client.get(url)
        assert r.status_code == 200 and r.content[:2] == b"PK"
        openpyxl.load_workbook(io.BytesIO(r.content))
    assert client.get("/assets.csv").text.lstrip("\ufeff").startswith("id,name,")
