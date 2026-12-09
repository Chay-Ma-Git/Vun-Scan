# Importing the inventory from Excel

**Inventory → Import** takes an Excel workbook (`.xlsx`) or a CSV. Nothing is saved until you have seen a preview of every row and pressed **Add / Update**.

## Quick start

1. On **Inventory**, choose **Import → Download the Excel template**. Or choose **Export** to get the current inventory as a workbook you can edit.
2. Fill in one row per *group* of identical devices (same model, same firmware), with a quantity. Only **vendor** or **model** is required. Add the **version** too: findings are only certain when VunScan knows it.
3. Choose **Import**, pick the file, and choose **Check file**. The preview lists every row as **New**, **Update**, **Merged**, **Skipped** or **Fix needed**, with the reason.
4. Choose **Add … asset groups**. Rows marked **Fix needed** are left out. Fix them in the file and import it again; rows already imported are updated, not duplicated.

The template's second sheet, **How to fill in**, explains every column. The template also has a drop-down for category and a check on quantity, and the version columns are formatted as Text.

## Columns

| Column | Required | Notes |
|---|---|---|
| `vendor`, `model` | one of them | e.g. `Cisco`, `UCSC-C240-M6SX`. They pick the product, which fills in what to watch. |
| `version`, `version_update`, `build` | recommended | Exactly as the vendor writes them: `4.3(2.240002)`, `8.0` + `update3e`. |
| `quantity` | no (default 1) | `1,000` and `1.000` both read as one thousand. |
| `name` | no | Default: vendor + model. |
| `category` | no | One of the categories in the template's drop-down. Default: from the product. |
| `location`, `owner`, `notes` | no | |
| `warranty_end`, `eol_date` | no | Excel dates, `2027-06-30`, or `30/06/2027`. `05/06/2027` is refused because it could mean either 5 June or 6 May. |
| `identifiers`, `keywords` | no | Advanced, separated by `;`. Leave them blank and they are filled in from the product. |
| `id` | no | Present in exported workbooks. Keep it, and that row updates that exact group. |

Common header names are recognised too: *Manufacturer* (vendor), *Model Number* / *Part Number* (model), *Qty*, *Firmware* (version), *Site* (location), *Hostname* (name), *Warranty*, *EOL*. Columns VunScan does not use, such as *Serial Number*, are listed as ignored. The header row can sit below a title row, and the inventory can be on any sheet: VunScan uses the first sheet whose first 10 rows contain a Vendor or Model column.

## Importing again

* A row with an `id` updates that group.
* A row without an `id` that matches an existing group (same name, vendor, model, version, update and location) updates it. Otherwise it is added.
* An update changes only what the file says. A blank cell, or a column the file does not have, keeps the current value. So a sheet with just `id` and `version` columns is a valid way to record firmware upgrades.
* Rows that repeat a group within the same file are merged, and their quantities are added.

## Excel behaviour this handles (and the sources)

| What Excel does | What VunScan does |
|---|---|
| **CSV (Comma delimited)** is written in the Windows code page; **CSV UTF-8** has a byte-order mark ([ExcelTips](https://excelribbon.tips.net/T013672_Different_CSV_Formats.html), [W3C CSVW tests](https://www.w3.org/2013/csvw/wiki/MS_Excel_compatibility_tests.html)). | Reads UTF-8 (with or without BOM), UTF-16, and Windows-1252. The preview says which encoding it used. |
| Where the decimal mark is a comma, Excel separates CSV fields with semicolons, following the Windows list separator ([Microsoft Support](https://support.microsoft.com/kb/819964), [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/a/11242502)). | Detects `,` `;` or tab from the header line and says so. |
| Values that look like numbers or dates are converted as they are typed; leading/trailing zeros are lost ([Stop automatically changing numbers to dates](https://support.microsoft.com/excel/stop-automatically-changing-numbers-to-dates), [Keeping leading zeros and large numbers](https://support.microsoft.com/en-us/office/keep-leading-zeros-and-large-numbers-1bf7b935-36e1-4985-842f-5dfa51f85fe7), [Set automatic data conversions](https://support.microsoft.com/en-us/excel/set-automatic-data-conversions)). | A version that arrives as a date is refused. A version that is a plain number (`8`, `7.1`) gets a warning: `7.10` saved as `7.1` sorts *below* `7.9`, so it would change which advisories match. The template formats those columns as Text, as Microsoft recommends, and the export keeps them as text. |
| `.xls` (Excel 97–2003) is a different binary format. | Refused, with the steps to save as `.xlsx`. |
| Password-protected workbooks are encrypted. | Refused, with what to do. |

**Fixing versions Excel already changed:** formatting a column as Text afterwards does not restore digits that were already dropped ([Microsoft](https://support.microsoft.com/en-us/office/keep-leading-zeros-and-large-numbers-1bf7b935-36e1-4985-842f-5dfa51f85fe7)). Format the column as Text, then type the affected versions again.

## Safety

Uploads are limited to 5 MB and 20,000 rows. A workbook is size-checked before it is unzipped, so a zip bomb is refused. XML is parsed with [defusedxml](https://pypi.org/project/defusedxml/), and VunScan refuses `.xlsx` files if defusedxml is missing. `tests/test_import.py` covers all of this, including files re-saved by a real spreadsheet application (LibreOffice) when one is installed.

## Command line

```bash
C:\VunScan\vunscan.cmd import inventory.xlsx
```

This applies the same rules and prints the same notes. If any row has an error, nothing is imported unless you add `--partial`.
