"""Reproductions from the independent import review: each failed before its fix."""
import io, json, zipfile, openpyxl, pytest
from vunscan import db as dbm, importer
from vunscan.config import Config

@pytest.fixture
def database(tmp_path):
    return dbm.Database(Config(data_dir=tmp_path).db_path)

def show(p):
    for r in p.rows:
        print("  line", r.line, r.action, r.target, {k: r.values.get(k) for k in ("name","vendor","model","version","quantity","_identifiers","_preset")}, r.errors, r.notes)

def test_csv_title_line_keeps_semicolon_detection(database):
    data = "Server and model inventory 2026\nname;vendor;model;version\nMDS A;Cisco;DS-C9132T-K9;9.4(2)\n".encode()
    try:
        p = importer.plan(database, "inv.csv", data); show(p)
    except importer.ImportError_ as e:
        print("ImportError_:", e); raise

def test_csv_starting_with_PK_is_read_as_csv(database):
    data = b"PKey,vendor,model,version\n1,Cisco,DS-C9132T-K9,9.4(2)\n"
    try:
        p = importer.plan(database, "inv.csv", data); show(p)
    except importer.ImportError_ as e:
        print("ImportError_:", e); raise

def test_bad_utf16_gets_a_message(database):
    data = b"\xff\xfe" + "vendor\tmodel\r\nCisco\tDS-C9132T-K9\r\n".encode("utf-16-le") + b"\x00"   # odd length (truncated)
    try:
        importer.plan(database, "inv.txt", data)
    except importer.ImportError_ as e:
        print("clean ImportError_:", e)
    except Exception as e:
        print("UNCAUGHT:", type(e).__name__, e); raise

def test_sql_server_2019_is_not_windows_server(database):
    data = b"name,vendor,model,version\nSQL cluster,Microsoft,SQL Server 2019,15.0.4385.2\nExchange,Microsoft,Exchange Server 2016,15.1.2507.39\n"
    p = importer.plan(database, "inv.csv", data); show(p)
    assert p.rows[0].values["_preset"] != "win2019"

def test_double_preview_then_confirm_does_not_duplicate(database):
    data = b"name,vendor,model,version,quantity\nMDS A,Cisco,DS-C9132T-K9,9.4(2),4\n"
    p1 = importer.plan(database, "inv.csv", data)
    p2 = importer.plan(database, "inv.csv", data)   # same file uploaded again (second tab / double submit) before confirming
    print("apply1", importer.apply(database, p1), "apply2", importer.apply(database, p2))
    with database.connect() as c:
        rows = [dict(r) for r in c.execute("SELECT id,name,quantity FROM assets")]
    print("assets:", rows)
    assert len(rows) == 1

def test_id_row_and_identical_row_add_up(database):
    data = b"name,vendor,model,version,quantity\nMDS A,Cisco,DS-C9132T-K9,9.4(2),4\n"
    importer.apply(database, importer.plan(database, "a.csv", data))
    with database.connect() as c:
        aid = c.execute("SELECT id FROM assets").fetchone()[0]
    data2 = f"id,name,vendor,model,version,quantity\n{aid},MDS A,Cisco,DS-C9132T-K9,9.4(2),4\n,MDS A,Cisco,DS-C9132T-K9,9.4(2),2\n".encode()
    p = importer.plan(database, "b.csv", data2); show(p)
    print(importer.apply(database, p))
    with database.connect() as c:
        print("assets:", [dict(r) for r in c.execute("SELECT id,name,quantity FROM assets")])

def test_multiline_cell_line_numbers(database):
    data = b'name,vendor,model,version,notes\nA,Cisco,DS-C9132T-K9,9.4(2),"line1\nline2\nline3"\nB,Cisco,DS-C9148T-K9,bad,\nC,Cisco,DS-C9396T,9.4(2),\n'
    p = importer.plan(database, "inv.csv", data); show(p)
    assert [r.line for r in p.rows] == [2, 5, 6]

def test_xlsx_trailing_formatted_rows(database):
    wb = openpyxl.Workbook(); ws = wb.active
    ws.append(["name","vendor","model","version"])
    ws.append(["MDS A","Cisco","DS-C9132T-K9","9.4(2)"])
    for r in range(3, 20010):
        ws.cell(row=r, column=4).number_format = "@"    # column formatted as Text down a range, as the docs ask
    buf = io.BytesIO(); wb.save(buf)
    try:
        p = importer.plan(database, "inv.xlsx", buf.getvalue()); show(p)
    except importer.ImportError_ as e:
        print("ImportError_:", e); raise



def build(mutate):
    wb = openpyxl.Workbook(); ws = wb.active
    ws.append(["name","vendor","model","version"]); ws.append(["A","Cisco","DS-C9132T-K9","9.4(2)"])
    buf = io.BytesIO(); wb.save(buf)
    zin = zipfile.ZipFile(io.BytesIO(buf.getvalue())); out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for i in zin.infolist():
            d = zin.read(i.filename)
            if i.filename == "xl/worksheets/sheet1.xml":
                d = mutate(d)
            z.writestr(i, d)
    return out.getvalue()

@pytest.mark.parametrize("name,mutate", [
    ("truncated sheet xml", lambda d: d[:len(d)//2]),
    ("sheet xml with DTD", lambda d: d.replace(b"<worksheet", b'<!DOCTYPE x [<!ENTITY e "x">]><worksheet', 1)),
])
def test_damaged_sheet(tmp_path, name, mutate):
    database = dbm.Database(Config(data_dir=tmp_path).db_path)
    try:
        importer.plan(database, "inv.xlsx", build(mutate))
        print(name, "-> parsed")
    except importer.ImportError_ as e:
        print(name, "-> clean ImportError_:", e)
    except Exception as e:
        print(name, "-> UNCAUGHT", type(e).__name__, str(e)[:100]); raise
