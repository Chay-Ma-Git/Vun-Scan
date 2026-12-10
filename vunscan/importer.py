"""Inventory import from the files people actually have: an Excel workbook (.xlsx) or a CSV saved by Excel.

Nothing here writes to the database until `apply()` is called with a plan the person has seen in the
preview, and the plan says, row by row, what will happen and why. The rules below come from how Excel
really writes files (see docs/IMPORT.md for the sources):

* "CSV UTF-8" starts with a byte-order mark; plain "CSV (Comma delimited)" is written in the Windows
  code page (cp1252 for Western European locales), so non-ASCII text must be decoded from that.
* Where the decimal mark is a comma (most of Europe), Excel separates CSV fields with semicolons.
* Excel turns some values into numbers or dates as they are typed (8.0 -> 8, 7.10 -> 7.1, 1-2 -> a date)
  unless the column is formatted as Text. A version that arrives as a number or a date is flagged.
* An .xlsx file is zipped XML from someone else's computer: it is size-checked before it is unzipped, and
  parsed with defusedxml (openpyxl uses it automatically when it is installed; requirements.txt pins it).
"""
from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from . import catalog, cpe, db as dbm, presets, selfcheck
from .statuses import CATEGORIES, known_category

MAX_BYTES = 5 * 1024 * 1024            # an inventory is kilobytes; 5 MB leaves room for big workbooks
MAX_UNZIPPED = 60 * 1024 * 1024        # guard against zip bombs before openpyxl unzips anything
MAX_ROWS = 20000

MAX_COLS = 64   # an inventory sheet has about 17; anything past this is ignored
COLUMNS = ["id", "name", "category", "vendor", "model", "quantity", "version", "version_update", "build",
           "location", "owner", "warranty_end", "eol_date", "identifiers", "keywords", "notes"]
TEXT_COLUMNS = {"version", "version_update", "build", "model"}   # kept as typed: never numbers or dates

# what the column means, shown in the template's "How to fill in" sheet and the import dialog
HELP = {
    "id": "Leave blank for new rows. Rows exported from VunScan carry it: keep it to update that asset group.",
    "name": "Your name for the group, e.g. \"UCS C240 M6 - DC1\". Blank: vendor + model.",
    "category": "One of: " + ", ".join(CATEGORIES) + ". Blank: taken from the product.",
    "vendor": "Required (or model). e.g. Cisco, Dell, HPE, VMware, NVIDIA.",
    "model": "Required (or vendor). The model or part number as the vendor writes it, e.g. UCSC-C240-M6SX.",
    "quantity": "How many identical units. Blank: 1.",
    "version": "Firmware / OS version exactly as the vendor shows it, e.g. 4.3(2.240002). Keep the column as Text.",
    "version_update": "Update or patch level if the vendor has one, e.g. ESXi update3e.",
    "build": "Build number, if any.",
    "location": "Site, room or rack.",
    "owner": "Team or person responsible.",
    "warranty_end": "Date, e.g. 2027-06-30.",
    "eol_date": "Vendor end-of-life / end-of-support date.",
    "identifiers": "Advanced: product identifiers separated by ; (blank: filled in from the product).",
    "keywords": "Advanced: words to watch in advisories, separated by ; (blank: from the product).",
    "notes": "Anything else.",
}

# headers people commonly use for the same thing (matched after lower-casing and squashing spaces/dashes)
ALIASES = {
    "asset": "name", "asset_name": "name", "asset_group": "name", "group": "name", "hostname": "name", "host": "name",
    "type": "category", "device_type": "category",
    "manufacturer": "vendor", "make": "vendor", "brand": "vendor",
    "model_number": "model", "model_name": "model", "model_no": "model", "model_nr": "model", "model_num": "model",
    "model_": "model", "device_model": "model", "hardware_model": "model", "hw_model": "model", "product": "model", "part_number": "model", "pid": "model", "sku": "model",
    "qty": "quantity", "count": "quantity", "units": "quantity",
    "firmware": "version", "firmware_version": "version", "os_version": "version", "software_version": "version", "fw": "version",
    "fw_ver": "version", "fw_version": "version", "firmware_ver": "version", "sw_version": "version", "sw_ver": "version",
    "ver": "version", "version_number": "version", "os_ver": "version", "running_version": "version",
    "update": "version_update", "patch": "version_update", "patch_level": "version_update", "update_patch_level": "version_update",
    "build_number": "build",
    "site": "location", "site_rack": "location", "datacenter": "location", "data_center": "location", "rack": "location",
    "team": "owner", "responsible": "owner",
    "warranty": "warranty_end", "warranty_expiry": "warranty_end", "warranty_end_date": "warranty_end", "support_end": "warranty_end",
    "support_end_date": "warranty_end", "end_of_warranty": "warranty_end",
    "eol": "eol_date", "end_of_life": "eol_date", "end_of_support": "eol_date", "eos": "eol_date",
    "comment": "notes", "comments": "notes", "note": "notes",
}


class ImportError_(Exception):
    """The file as a whole cannot be read. The message says what to do."""


@dataclass
class Row:
    line: int                                       # spreadsheet row number, as Excel shows it
    values: dict
    action: str = "add"                             # add | update | merge | skip | error
    target: int | None = None                       # existing asset id (update) or line merged into (merge)
    notes: list[str] = field(default_factory=list)  # warnings: imported, but worth a look
    errors: list[str] = field(default_factory=list)


@dataclass
class Plan:
    filename: str
    source: str                                     # what kind of file it was, in words
    rows: list[Row]
    ignored_columns: list[str]
    file_notes: list[str]
    columns: set = field(default_factory=set)       # the VunScan columns the file has

    def count(self, action: str) -> int:
        return sum(1 for r in self.rows if r.action == action)

    @property
    def applicable(self) -> list[Row]:
        return [r for r in self.rows if r.action in ("add", "update")]


# ---------------------------------------------------------------- reading the file

def read(filename: str, data: bytes) -> tuple[list[str], list[tuple[int, list]], str, list[str]]:
    """Return (headers, [(line, cells)], description, notes) from an .xlsx or CSV upload."""
    name = (filename or "").lower()
    if len(data) > MAX_BYTES:
        raise ImportError_(f"The file is {len(data) // 1024 // 1024} MB; the limit is {MAX_BYTES // 1024 // 1024} MB. "
                           "An inventory is normally far smaller: check it is the right file.")
    if not data.strip():
        raise ImportError_("The file is empty.")
    if name.endswith((".xlsx", ".xlsm")) or (data[:4] == b"PK\x03\x04" and not name.endswith((".csv", ".txt"))):
        return _read_xlsx(data)
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" or name.endswith(".xls"):
        raise ImportError_("This is an old Excel 97-2003 workbook (.xls). In Excel choose File > Save As > "
                           "Excel Workbook (.xlsx), then import that.")
    if name.endswith((".numbers", ".ods")):
        raise ImportError_("Export the sheet as .xlsx or CSV first (File > Export To / Save As).")
    return _read_csv(data)


def _read_xlsx(data: bytes):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        total = sum(i.file_size for i in zf.infolist())
    except zipfile.BadZipFile:
        raise ImportError_("This file is not a valid .xlsx workbook. Open it in Excel and save it again as "
                           "Excel Workbook (.xlsx).") from None
    if total > MAX_UNZIPPED:
        raise ImportError_("The workbook unpacks to more than 60 MB. Copy just the inventory sheet into a new "
                           "workbook and import that.")
    if any(i.filename.lower().startswith("xl/encryption") or i.filename == "EncryptedPackage" for i in zf.infolist()):
        raise ImportError_("The workbook is password-protected. Save a copy without a password and import that.")
    import openpyxl                                           # imported here so CSV-only installs still start
    from openpyxl import DEFUSEDXML
    if not DEFUSEDXML:                                        # never parse someone else's XML without the guard
        raise ImportError_("Excel files are turned off on this server because the defusedxml package is missing "
                           "(it is in requirements.txt). Save the sheet as CSV UTF-8 and import that, or reinstall.")
    try:
        wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as e:                                    # openpyxl raises many types for damaged files
        raise ImportError_(f"Excel file could not be read ({type(e).__name__}). Open it in Excel, save it again "
                           "as Excel Workbook (.xlsx), and retry.") from None
    try:
        notes = []
        # the first sheet whose header row (within the first 10 rows) names a vendor or model column
        for ws in wb.worksheets:
            # the size a file declares can be wrong (or 16384 columns wide): measure it, and read at most MAX_COLS
            ws.reset_dimensions()
            rows = ws.iter_rows(values_only=True, max_col=MAX_COLS)
            head, skipped = None, 0
            for n, cells in enumerate(rows, start=1):
                if n > 10:
                    break
                keys = {_key(c) for c in cells if c is not None}
                if keys & {"vendor", "model"}:
                    head = (n, list(cells))
                    break
            if head:
                if ws.title != wb.worksheets[0].title:
                    notes.append(f"Used the sheet \"{ws.title}\": it is the first one with a Vendor or Model column.")
                if head[0] > 1:
                    notes.append(f"Headers found on row {head[0]}; rows above it were ignored.")
                out = []
                for line, cells in enumerate(rows, start=head[0] + 1):
                    if all(c is None or (isinstance(c, str) and not c.strip()) for c in cells):
                        continue          # formatted but empty (e.g. a column set to Text down to row 20000)
                    if len(out) >= MAX_ROWS:
                        raise ImportError_(f"More than {MAX_ROWS} rows. Split the file.")
                    out.append((line, list(cells)))
                return [("" if h is None else str(h)) for h in head[1]], out, "Excel workbook", notes
        raise ImportError_("No sheet has a Vendor or Model column in its first 10 rows. Add a header row "
                           "(download the template to see one).")
    except ImportError_:
        raise
    except Exception as e:                                    # a damaged sheet only shows up while reading it
        raise ImportError_(f"Excel file could not be read ({type(e).__name__}). Open it in Excel, save it again "
                           "as Excel Workbook (.xlsx), and retry.") from None
    finally:
        wb.close()


def _read_csv(data: bytes):
    notes = []
    if data[:3] == b"\xef\xbb\xbf":
        text, kind = data[3:].decode("utf-8", errors="replace"), "CSV (UTF-8)"
    elif data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            text, kind = data.decode("utf-16"), "Unicode text (UTF-16)"
        except UnicodeDecodeError:
            raise ImportError_("The file is marked as Unicode text (UTF-16) but is damaged. Open it in Excel and "
                               "save it again as CSV UTF-8.") from None
    else:
        try:
            text, kind = data.decode("utf-8"), "CSV (UTF-8)"
        except UnicodeDecodeError:
            # Excel's plain "CSV (Comma delimited)" uses the Windows code page
            text, kind = data.decode("cp1252", errors="replace"), "CSV (Windows encoding)"
            notes.append("Saved as plain \"CSV (Comma delimited)\", so letters outside English were read with the "
                         "Western European code page. If any names look wrong, save as \"CSV UTF-8\" instead.")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    # guess the separator from the header row (a title line above it may have no separators at all)
    first = next((ln for ln in lines[:10] if re.search(r"vendor|model", ln, re.I) and re.search(r"[,;\t]", ln)),
                 lines[0] if lines else "")
    delim = max([",", ";", "\t"], key=first.count)
    if delim != ",":
        notes.append({";": "Fields are separated by semicolons (Excel does this where the decimal mark is a comma).",
                      "\t": "Fields are separated by tabs."}[delim])
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delim)
    try:
        starts, all_rows, prev = [], [], 0
        for cells in reader:                  # a quoted cell can span lines: remember where each row starts
            starts.append(prev + 1)
            all_rows.append(cells)
            prev = reader.line_num
    except csv.Error as e:
        raise ImportError_(f"The CSV could not be read: {e}. Open it in Excel and save it again.") from None
    head_at = next((i for i, cells in enumerate(all_rows[:10]) if {_key(c) for c in cells} & {"vendor", "model"}), None)
    if head_at is None:
        raise ImportError_("No Vendor or Model column found in the first 10 lines. The first line should be the "
                           "column names (download the template to see them).")
    if head_at:
        notes.append(f"Headers found on line {starts[head_at]}; lines above it were ignored.")
    body = [(starts[i], cells) for i, cells in enumerate(all_rows) if i > head_at]
    if len(body) > MAX_ROWS:
        raise ImportError_(f"More than {MAX_ROWS} rows. Split the file.")
    return all_rows[head_at], body, kind, notes


def _key(header) -> str:
    k = re.sub(r"[\s\-/]+", "_", str(header or "").strip().lower()).strip("_")
    k = re.sub(r"[^a-z0-9_]", "", k)
    return ALIASES.get(k, k)


# ---------------------------------------------------------------- understanding the values

def _text(v) -> str:
    if v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, datetime):
        return v.date().isoformat() if v.time() == datetime.min.time() else v.isoformat(sep=" ")
    if isinstance(v, date):
        return v.isoformat()
    return str(v).strip()


def _date(v) -> tuple[str | None, str | None]:
    """(ISO date, error). Accepts real dates, ISO text, unambiguous day/month text and Excel serial numbers."""
    if v is None or (isinstance(v, str) and not v.strip()):
        return None, None
    if isinstance(v, datetime):
        return v.date().isoformat(), None
    if isinstance(v, date):
        return v.isoformat(), None
    s = str(v).strip()
    if re.fullmatch(r"\d{5}(\.0+)?", s) and 20000 < float(s) < 80000:        # an Excel date serial in a CSV
        return (date(1899, 12, 30) + timedelta(days=int(float(s)))).isoformat(), None
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%Y.%m.%d", "%d-%b-%Y", "%d %b %Y", "%b %d %Y", "%b %d, %Y", "%d %B %Y", "%B %d, %Y",
                "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).date().isoformat(), None
        except ValueError:
            pass
    m = re.fullmatch(r"(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{4})", s)
    if m:
        a, b, y = int(m[1]), int(m[2]), int(m[3])
        try:
            if a > 12 >= b:
                return date(y, b, a).isoformat(), None                        # day first
            if b > 12 >= a:
                return date(y, a, b).isoformat(), None                        # month first
            if a == b:
                return date(y, a, b).isoformat(), None
            if a > 12 or b > 12 or not a or not b:                            # 13/14/2024, 0/5/2024
                raise ValueError
            return None, f"\"{s}\" could be {date(y, b, a):%d %b} or {date(y, a, b):%d %b}: write it as YYYY-MM-DD"
        except ValueError:
            return None, f"\"{s}\" is not a real date"
    return None, f"\"{s}\" is not a date VunScan recognises: write it as YYYY-MM-DD"


def _quantity(v) -> tuple[int, str | None]:
    if v is None or str(v).strip() == "":
        return 1, None
    if isinstance(v, (int, float)):
        f = float(v)
    else:
        s = re.sub(r"[\s  ']", "", str(v))
        if re.fullmatch(r"\d{1,3}([.,]\d{3})+", s):      # 1,000 (US) or 1.000 (DE): a thousands separator
            s = re.sub(r"[.,]", "", s)
        s = s.replace(",", ".")                          # 2,0 written with a decimal comma
        try:
            f = float(s)
        except ValueError:
            return 1, f"quantity \"{v}\" is not a number"
    if not f.is_integer() or f < 1:
        return 1, f"quantity \"{v}\" must be a whole number of 1 or more"
    if f > 1_000_000:
        return 1, f"quantity \"{v}\" is too large"
    return int(f), None


# ---------------------------------------------------------------- building the plan (no writes)

def plan(database: dbm.Database, filename: str, data: bytes) -> Plan:
    headers, body, kind, file_notes = read(filename, data)
    keys = [_key(h) for h in headers]
    ignored = [h for h, k in zip(headers, keys) if str(h or "").strip() and k not in COLUMNS]
    seen = {}
    for i, k in enumerate(keys):
        if k not in COLUMNS:
            continue
        if k in COLUMNS and k in seen:
            file_notes.append(f"Two columns mean \"{k}\" (\"{headers[seen[k]]}\" and \"{headers[i]}\"); the first one is used.")
        seen.setdefault(k, i)

    with database.connect() as c:
        existing = {r["id"]: dict(r) for r in c.execute("SELECT * FROM assets")}
    by_key = {_group_key(a): a["id"] for a in existing.values()}
    products = catalog.all_products(database)   # once, not once per row

    rows: list[Row] = []
    first_of: dict[tuple, Row] = {}
    for line, cells in body:
        raw = {k: (cells[i] if i < len(cells) else None) for k, i in seen.items()}
        if all(_text(v) == "" for v in raw.values()):
            continue                                              # blank lines are not worth a row in the preview
        r = Row(line=line, values={})
        v = r.values
        for k in COLUMNS:
            if k in ("quantity", "warranty_end", "eol_date"):
                continue
            v[k] = _text(raw.get(k))
        v["quantity"], err = _quantity(raw.get("quantity"))
        v["_given"] = {k for k, x in raw.items() if _text(x) != ""}   # what the file actually says
        if err:
            r.errors.append(err)
        for k in ("warranty_end", "eol_date"):
            v[k], err = _date(raw.get(k))
            if err:
                r.errors.append(f"{k.replace('_', ' ')}: {err}")
        for k in ("version", "version_update", "build"):
            cell = raw.get(k)
            # Excel turns "1-2" or "4.3" style text into dates as it is typed; in a CSV it then reads "01-Feb" / "Feb-04"
            looks_like_date = isinstance(cell, str) and re.fullmatch(r"\d{1,2}-[A-Za-z]{3}(-\d{2,4})?|[A-Za-z]{3}-\d{2,4}", cell.strip())
            if isinstance(cell, (date, datetime)) or looks_like_date:
                r.errors.append(f"{k.replace('_', ' ')}: Excel turned it into a date ({v[k]}). Format the column as Text and type it again")
            elif k == "version" and (isinstance(cell, (int, float)) or re.fullmatch(r"\d+(\.\d)?", v[k])):
                # Excel drops trailing zeros from anything that looks like a number: 7.10 -> 7.1, which sorts
                # below 7.9 and so changes which advisories match. A CSV cannot tell us, so check plain numbers.
                r.notes.append(f"check the version: {v[k]} looks like a number, and Excel drops trailing zeros "
                               f"(7.10 becomes 7.1, a different version). Format the column as Text if it was changed")
        # "iLO 5 v2.72", "DSM 7.1.1-42962", "ESXi 8.0 U2": keep the version, say what was dropped
        prefix = ""
        m = re.match(r"^\s*([A-Za-z][A-Za-z\- ]*?)\s*(?:\d+\s+)?v(?=\d)", v["version"]) or \
            re.match(r"^\s*([A-Za-z][A-Za-z\-]*(?:\s+[A-Za-z][A-Za-z\-]*)*)\s+(?=\d)", v["version"])
        if m and not re.fullmatch(r"v", m.group(1), re.I):
            prefix, rest = m.group(1).strip(), v["version"][m.end():].strip()
            gen = re.match(r"^(\d+)\s+(?=v?\d+[.(])", rest)
            if gen:
                prefix, rest = f"{prefix} {gen.group(1)}", rest[gen.end():].lstrip("vV")
            r.notes.append(f"version read as {rest} (from \"{v['version']}\")")
            v["version"] = rest
        elif re.match(r"^\s*v(?=\d)", v["version"], re.I):
            v["version"] = v["version"].strip()[1:]
        if not (v["vendor"] or v["model"]):
            r.action = "skip"
            r.notes.append("no vendor or model")
            rows.append(r)
            continue
        if v["category"]:
            match = known_category(v["category"])
            if match:
                v["category"] = match
            else:
                r.notes.append(f"category \"{v['category']}\" is not one of VunScan's; a new group takes the "
                               "product's category, an existing one keeps its own")
                v["category"] = ""
                v["_given"].discard("category")

        # what it is: the product preset fills in identifiers / keywords that were left blank
        preset = catalog.guess(database, v["vendor"], v["model"], products)
        idents = [s.strip() for s in v["identifiers"].split(";") if s.strip()]
        kws = [s.strip() for s in v["keywords"].split(";") if s.strip()]
        if not idents and preset:
            idents = presets.expand(preset, v["model"], "", "")
        if not kws and preset:
            kws = list(preset["keywords"])
        try:
            idents = [str(cpe.Identity.parse(i)) for i in idents]
        except ValueError as e:
            r.errors.append(f"identifiers: {e}")
        if not idents and not kws and not r.errors:
            what = f"{v['vendor']} {v['model']}".strip()
            r.errors.append(f"VunScan has no product for \"{what}\" yet. Add one device of it with Add… › Asset (it can "
                            "search NVD for the product), then import again; or fill the identifiers / keywords columns")
        generic = {"version", "ver", "release", "firmware", "fw", "build", "os", "software", "sw", "v"}
        squash = lambda t: re.sub(r"[^a-z0-9]", "", t.lower())   # noqa: E731
        if preset and prefix and prefix.lower() not in generic and \
                squash(prefix) not in squash(preset["label"] + " " + " ".join(preset.get("keywords", []))):
            r.notes.append(f"the version says \"{prefix}\", but this row is checked as \"{preset['label']}\": "
                           "make sure that is the product whose version this is")
        v["_identifiers"], v["_keywords"] = idents, kws
        # The second part of the version (VMware update, ServiceDesk Plus build, PAN-OS hotfix): a Build column
        # is it for products that have one; a product without one ignores it; the version typed twice is not one.
        uses_update = bool(preset) and any("#{u}" in i for i in preset["identifiers"])
        if uses_update and not v["version_update"] and v["build"]:
            v["version_update"] = v["build"]
            v["_given"].add("version_update")
        if v["version_update"] and v["version_update"] == v["version"]:
            r.notes.append(f"update {v['version_update']} is the same as the version: left empty")
            v["version_update"] = ""
        elif v["version_update"] and preset and not uses_update:
            r.notes.append(f"\"{v['version_update']}\" ignored: {preset['label']} versions have no update part")
            v["version_update"] = ""
        v["_preset"] = (preset or {}).get("key", "")
        v["name"] = v["name"] or f"{v['vendor']} {v['model']}".strip()
        v["category"] = v["category"] or (preset or {}).get("category", "Other")
        if not v["version"]:
            r.notes.append("no version: findings will be marked \"version unknown\" until it is filled in")

        if r.errors:
            r.action = "error"
        elif v["id"]:
            try:
                aid = int(float(v["id"]))
            except (ValueError, OverflowError):
                aid = None
            if aid in existing:
                r.action, r.target = "update", aid
                first_of.setdefault(_group_key(v), r)
            else:
                r.action = "error"
                r.errors.append(f"id {v['id']} is not in the inventory (deleted?). Clear the id to add it as new")
        else:
            key = _group_key(v)
            if key in first_of:                                   # same group twice in the file: add up quantities
                first = first_of[key]
                first.values["quantity"] += v["quantity"]
                first.values["_given"].add("quantity")    # the sum replaces the current quantity
                r.action, r.target = "merge", first.line
            elif key in by_key:
                r.action, r.target = "update", by_key[key]
                first_of[key] = r
            else:
                first_of[key] = r
        rows.append(r)
    if not rows:
        raise ImportError_("The file has column names but no rows under them.")
    return Plan(filename=filename, source=kind, rows=rows, ignored_columns=ignored, file_notes=file_notes, columns=set(seen))


def _group_key(a: dict) -> tuple:
    """Rows describing the same group: same name, vendor, model, version, update and location."""
    name = a.get("name") or f"{a.get('vendor', '')} {a.get('model', '')}".strip()
    return tuple(str(x or "").strip().lower() for x in (name, a.get("vendor"), a.get("model"), a.get("version"),
                                                       a.get("version_update"), a.get("location")))


def _cell(x):
    """Control characters (pasted from a terminal, say) make openpyxl refuse the whole export."""
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    return ILLEGAL_CHARACTERS_RE.sub("", x) if isinstance(x, str) else x


def apply(database: dbm.Database, p: Plan) -> tuple[int, int]:
    """Write the plan's add / update rows in one transaction. Returns (added, updated)."""
    now = dbm.now()
    added = updated = 0
    with database.connect() as c:
        c.execute("BEGIN IMMEDIATE")   # one writer: two confirms of the same preview can't both add
        groups = {_group_key(dict(a)): a["id"] for a in c.execute("SELECT * FROM assets")}
        for r in p.applicable:
            v = r.values
            fields = dict(name=v["name"], category=v["category"], vendor=v["vendor"], model=v["model"], quantity=v["quantity"],
                          version=v["version"], version_update=v["version_update"], build=v["build"], location=v["location"],
                          owner=v["owner"], warranty_end=v["warranty_end"], eol_date=v["eol_date"], notes=v["notes"],
                          identifiers=json.dumps(v["_identifiers"]), keywords=json.dumps(v["_keywords"]), preset=v["_preset"])
            target = r.target if r.action == "update" else groups.get(_group_key(v))
            if target:   # planned as an update, or added since the preview was made (the same file twice)
                old = c.execute("SELECT * FROM assets WHERE id=?", (target,)).fetchone()
                if old is None:
                    continue
                # an update only changes what the file says: a missing column or a blank cell keeps the current value
                for k in list(fields):
                    if ("model" if k == "preset" else k) not in v["_given"]:
                        fields[k] = old[k]
                # a model VunScan has no product for does not clear the product picked before; this server's own
                # entry always stays itself
                if not fields["preset"] or old["preset"] == selfcheck.PRESET_KEY:
                    fields["preset"] = old["preset"]
                # a new model that is a different product: check it as that product, not as the old one
                elif "model" in v["_given"] and fields["preset"] != old["preset"]:
                    if "identifiers" not in v["_given"]:
                        fields["identifiers"] = json.dumps(v["_identifiers"])
                    if "keywords" not in v["_given"]:
                        fields["keywords"] = json.dumps(v["_keywords"])
                c.execute(f"UPDATE assets SET {', '.join(k + '=?' for k in fields)}, updated_at=? WHERE id=?",
                          (*fields.values(), now, target))
                updated += 1
            else:
                aid = c.execute(f"INSERT INTO assets ({', '.join(fields)}, created_at, updated_at) VALUES "
                                f"({', '.join('?' for _ in fields)}, ?, ?)", (*fields.values(), now, now)).lastrowid
                groups[_group_key(v)] = aid
                added += 1
    return added, updated


# ---------------------------------------------------------------- template / export workbook

def workbook(rows: list[dict], examples: bool) -> bytes:
    """An .xlsx people can fill in: Text-formatted version columns, a category drop-down, date columns,
    frozen header, and a sheet explaining every column. Used for the template and the inventory export."""
    import openpyxl
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Inventory"
    ws.append(COLUMNS)
    head_fill = PatternFill("solid", fgColor="E8E8ED")
    for i, col in enumerate(COLUMNS, start=1):
        cell = ws.cell(row=1, column=i)
        cell.font, cell.fill = Font(bold=True), head_fill
        letter = get_column_letter(i)
        ws.column_dimensions[letter].width = {"name": 30, "model": 22, "version": 18, "identifiers": 34, "keywords": 24,
                                              "notes": 40, "category": 16, "id": 7}.get(col, 14)
    ws.freeze_panes = "A2"
    for r in rows:
        ws.append([_cell(r.get(k)) if k not in ("identifiers", "keywords")
                   else _cell("; ".join(dbm.loads(r.get(k) or "[]"))) for k in COLUMNS])
    last = max(ws.max_row, 500)
    for i, col in enumerate(COLUMNS, start=1):
        letter = get_column_letter(i)
        for (cell,) in ws.iter_rows(min_row=2, max_row=last, min_col=i, max_col=i):
            if isinstance(cell.value, str) and cell.value.startswith("="):
                cell.data_type = "s"                          # text, never a live formula (=HYPERLINK, =WEBSERVICE)
            if col in TEXT_COLUMNS or col in ("identifiers", "keywords", "name", "notes", "location", "owner"):
                cell.number_format = "@"                      # Text: Excel keeps 8.0 as "8.0"
            elif col in ("warranty_end", "eol_date"):
                cell.number_format = "yyyy-mm-dd"
                if isinstance(cell.value, str) and cell.value:
                    try:
                        cell.value = date.fromisoformat(cell.value)
                    except ValueError:
                        pass
    # From a hidden sheet: a list typed into the rule itself is limited to 255 characters, which the
    # category names exceed.
    lists = wb.create_sheet("Lists")
    for c in CATEGORIES:
        lists.append([c])
    lists.sheet_state = "hidden"
    dv = DataValidation(type="list", formula1=f"Lists!$A$1:$A${len(CATEGORIES)}", allow_blank=True,
                        error="Pick one of the categories in the list.", errorTitle="Category")
    cat_col = get_column_letter(COLUMNS.index("category") + 1)
    dv.add(f"{cat_col}2:{cat_col}{last}")
    ws.add_data_validation(dv)
    dq = DataValidation(type="whole", operator="between", formula1="1", formula2="1000000", allow_blank=True,
                        error="A whole number of 1 or more.", errorTitle="Quantity")
    q_col = get_column_letter(COLUMNS.index("quantity") + 1)
    dq.add(f"{q_col}2:{q_col}{last}")
    ws.add_data_validation(dq)

    howto = wb.create_sheet("How to fill in", 1)
    howto.append(["Column", "What to put in it"])
    howto["A1"].font = howto["B1"].font = Font(bold=True)
    for col in COLUMNS:
        howto.append([col, HELP[col]])
    howto.append([])
    for line in ("One row per group of identical devices (same model and version). Vendor or model is required; everything else is optional.",
                 "Rows that repeat the same name, vendor, model, version and location are added together (quantities summed).",
                 "Importing the same file again updates those groups instead of adding them twice. Rows with an id update that exact group.",
                 "VunScan shows a preview of every row before anything is saved."):
        howto.append(["", line])
    howto.column_dimensions["A"].width, howto.column_dimensions["B"].width = 16, 110
    for row in howto.iter_rows(min_row=2):
        row[1].alignment = Alignment(wrap_text=True, vertical="top")
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


EXAMPLES = [
    dict(name="UCS C240 M6SX - DC1", category="Compute - Rack Servers", vendor="Cisco", model="UCSC-C240-M6SX", quantity=9,
         version="4.3(2.240002)", location="DC1", owner="Compute team"),
    dict(name="MDS 9132T", category="Network - SAN Switching", vendor="Cisco", model="DS-C9132T-K9", quantity=8, version="9.4(2)"),
    dict(name="ESXi 8.0 hosts", category="Virtualization", vendor="VMware", model="ESXi", quantity=24, version="8.0",
         version_update="update3e"),
    dict(name="PowerStore 1200T", category="Storage - Unified Arrays", vendor="Dell", model="PowerStore 1200T", quantity=2, version="4.1.0.0",
         warranty_end="2027-06-30"),
]
