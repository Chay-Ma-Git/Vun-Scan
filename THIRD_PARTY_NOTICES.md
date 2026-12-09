# Third-party components

VunScan ships no third-party code of its own except the two fonts below. Python packages are installed from PyPI at install time, pinned to exact versions **with SHA-256 hashes** in [`requirements.txt`](requirements.txt). The installer uses `pip --require-hashes`, so a tampered or substituted package fails to install.

All licenses are permissive. None is copyleft except MPL-2.0 (certifi), whose file-level terms only apply if certifi's own files are modified, and VunScan doesn't modify them.

## Python packages (runtime)

| Package | Version | License | Why it's here |
|---|---|---|---|
| fastapi | 0.166.0 | MIT | web framework |
| starlette | 1.10.0 | BSD-3-Clause | used by FastAPI |
| uvicorn | 0.56.0 | BSD-3-Clause | web server |
| click | 8.5.1 | BSD-3-Clause | used by uvicorn |
| h11 | 0.16.0 | MIT | HTTP/1.1 protocol (uvicorn, httpx) |
| jinja2 | 3.1.6 | BSD-3-Clause | HTML templates (autoescaping on) |
| markupsafe | 3.0.4 | BSD-3-Clause | used by Jinja2 |
| httpx | 0.29.0 | BSD-3-Clause | outbound HTTPS to NVD / CISA / FIRST / OSV / feeds |
| httpcore | 1.0.9 | BSD-3-Clause | used by httpx |
| anyio | 4.16.0 | MIT | async I/O |
| idna | 3.21 | BSD-3-Clause | hostname handling |
| certifi | 2026.11.20 | MPL-2.0 | Mozilla CA bundle (or set `ca_bundle` to the client's own CA) |
| pydantic / pydantic-core | 2.14.4 / 2.50.5 | MIT | request validation (used by FastAPI) |
| python-multipart | 0.0.34 | Apache-2.0 | form and CSV uploads |
| typing-extensions | 4.16.0 | PSF-2.0 | used by pydantic |
| typing-inspection, annotated-types, annotated-doc | 0.4.5, 0.8.0, 0.0.7 | MIT | used by pydantic / FastAPI |
| opentelemetry-api | 1.46.1 | Apache-2.0 | required by FastAPI; see the note below |
| openpyxl | 3.1.5 | MIT | reads uploaded Excel workbooks (.xlsx) and writes the inventory template / export |
| et-xmlfile | 2.0.0 | MIT | used by openpyxl to write .xlsx |
| defusedxml | 0.7.1 | PSF-2.0 | safe XML parsing for uploaded workbooks; openpyxl switches to it automatically, and VunScan refuses .xlsx uploads if it is missing (see below) |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | reads a `.pfx` certificate for HTTPS (only used when `tls_cert` is a .pfx) |
| cffi / pycparser | 2.1.1 / 3.12 | MIT / BSD-3-Clause | used by cryptography |

**About opentelemetry-api.** Recent FastAPI releases depend on the OpenTelemetry *API* package. On its own it is a no-op interface: it has no exporter and makes no network calls. VunScan also turns FastAPI's telemetry off explicitly (`vunscan/web.py`), so nothing is collected or sent even if `OTEL_*` / `FASTAPI_OTEL_*` environment variables are set on the server.

**About Excel uploads.** An .xlsx file is zipped XML from someone else's computer. openpyxl alone [does not guard against XML entity-expansion attacks](https://openpyxl.readthedocs.io/en/stable/#security); with defusedxml installed it uses defusedxml's parsers automatically (`openpyxl/xml/__init__.py`, `DEFUSEDXML`). VunScan checks that flag and refuses workbooks if it is off, checks the unzipped size (60 MB) before opening, and limits uploads to 5 MB. `tests/test_import.py` sends an entity-expansion workbook and a zip bomb and expects both to be refused.

Python itself is licensed under the PSF License. Every package's own licence file is installed alongside it (in `.venv\Lib\site-packages\<package>-<version>.dist-info\`), which meets the MIT/BSD/Apache requirement to keep the notice with the software.

## Bundled assets

| Asset | License | File |
|---|---|---|
| Inter (variable font) | SIL Open Font License 1.1 | `vunscan/static/fonts/LICENSE-Inter.txt` |
| JetBrains Mono | SIL Open Font License 1.1 | `vunscan/static/fonts/LICENSE-JetBrainsMono.txt` |

The OFL permits bundling and redistribution with software, and changing the fonts (these files are cut down to the characters the app uses). Neither font declares a Reserved Font Name, so the cut-down files may keep their names. The fonts are not sold on their own.

The CSS names Apple's and Microsoft's system fonts (SF Pro, SF Mono, Segoe UI) only as *preferences*. None of them is bundled or downloaded: a browser uses one only if it is already installed on that computer, under that computer's own licence.

Icons are inline SVG drawn for this project, except the **settings (gear)** icon, whose outline follows [Feather Icons](https://github.com/feathericons/feather) (MIT, notice below). There are no CDNs, external web fonts or analytics, and the browser loads nothing from outside the server.

The look follows Apple's Human Interface Guidelines as a design reference only. No Apple artwork, SF Symbols, fonts or trademarks are included.

### Feather Icons: MIT License

```
The MIT License (MIT)

Copyright (c) 2013-2023 Cole Bemis

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Data sources (not redistributed)

| Source | Terms |
|---|---|
| NIST NVD | US government work, public domain; NVD asks users to show "This product uses the NVD API but is not endorsed or certified by the NVD" (shown in Settings → About and the README) |
| CISA KEV | US government work, public domain |
| FIRST EPSS | free to use; attribution to FIRST.org requested |
| OSV.dev (Google) | data under CC-BY 4.0 / per-source terms (GitHub Advisory Database: CC-BY 4.0); used to check VunScan's own packages; links point back to osv.dev |
| Cisco openVuln API (optional) | needs your own free Cisco API credentials and is used under Cisco's API terms of use; results are kept for your own matching and link back to Cisco's advisories |
| Vendor advisory feeds (e.g. Cisco PSIRT RSS) | read for matching only; links point back to the vendor |

## Re-checking

```bash
pip install pip-audit pip-licenses
pip-audit -r requirements.txt          # known vulnerabilities (PyPI advisory DB / OSV)
pip-licenses --from=mixed              # licenses of what's installed
```

To update dependencies, edit `requirements.in`, then run `uv pip compile requirements.in --universal --python-version 3.11 --generate-hashes -o requirements.txt` and re-run both checks.
