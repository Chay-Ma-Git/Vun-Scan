"""Web UI (FastAPI + server-rendered Jinja). No external CDNs - works on an isolated network."""
from __future__ import annotations

import csv
import re
import hashlib
import hmac
import io
import json

import httpx
import threading
from datetime import date, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, catalog, cpe, db as dbm, notifier, presets
from .config import Config, load
from .scanner import Scanner, ScanError, asset_identities
from .security import SECURITY_HEADERS, WEAK_SECRETS, UnsafeURL, csv_cell, redact_url, safe_next, safe_url
from .sources.feeds import Feeds
from .statuses import CATEGORIES, HANDLED, OPEN, SEV_RANK, SEVERITIES, STATUSES

HERE = Path(__file__).parent
COOKIE = "vunscan_user"


def create_app(cfg: Config | None = None) -> FastAPI:
    cfg = cfg or load()
    # Refuse to start insecurely: a guessable cookie key lets anyone forge a sign-in, and an
    # empty password lets anyone on the network in. `open_access = true` is an explicit opt-out.
    if cfg.secret_key in WEAK_SECRETS or len(cfg.secret_key) < 32:
        raise SystemExit("config.toml: [app] secret_key must be a random string of 32+ characters "
                         "(the Windows installer generates one).")
    if not cfg.password and not cfg.open_access:
        raise SystemExit("config.toml: set [app] password (shared UI password), or set open_access = true "
                         "if the server is protected some other way (e.g. IIS Windows Authentication).")
    database = dbm.Database(cfg.db_path)
    # Telemetry: FastAPI's built-in OpenTelemetry hooks are switched off explicitly, so the
    # app never exports traces/metrics even if OTEL_* / FASTAPI_OTEL_* variables are set.
    app = FastAPI(title=cfg.app_name, docs_url=None, redoc_url=None, openapi_url=None,
                  telemetry={"tracing": False, "metrics": False, "logs": False,
                             "operation_spans": False, "auto_configure": False})
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    tpl = Jinja2Templates(directory=HERE / "templates")
    tpl.env.globals.update(cfg=cfg, STATUSES=STATUSES, SEVERITIES=SEVERITIES, CATEGORIES=CATEGORIES,
                           CONF=cpe.CONFIDENCE_LABELS, version=__version__, PART_LABELS=cpe.PART_LABELS)
    tpl.env.filters["ago"] = _ago
    tpl.env.filters["d"] = lambda v: (v or "")[:10]
    tpl.env.filters["loads"] = dbm.loads
    tpl.env.filters["safe_url"] = safe_url
    tpl.env.filters["redact_url"] = redact_url
    tpl.env.globals["qs"] = lambda params, **kw: urlencode({k: v for k, v in {**params, **kw}.items() if v not in (None, "")})
    state = {"scan_thread": None}

    # ---------- auth: optional shared password, always a name for the audit trail ----------
    def sign(name: str) -> str:
        # The password is part of the key, so changing it signs everyone out.
        key = hashlib.sha256(f"{cfg.secret_key}\0{cfg.password}".encode()).digest()
        sig = hmac.new(key, name.encode(), hashlib.sha256).hexdigest()
        return f"{name}|{sig}"

    def current_user(request: Request) -> str | None:
        raw = request.cookies.get(COOKIE, "")
        name, _, sig = raw.rpartition("|")
        if name and hmac.compare_digest(sign(name), raw):
            return name
        return None

    trusted = {urlsplit(o).netloc.lower() for o in [cfg.base_url, *cfg.trusted_origins] if o}

    @app.middleware("http")
    async def require_login(request: Request, call_next):
        path = request.url.path
        # CSRF: state-changing requests must come from a page served by this app.
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            src = request.headers.get("origin") or request.headers.get("referer") or ""
            if urlsplit(src).netloc.lower() not in trusted | {request.url.netloc.lower()}:
                return PlainTextResponse("Cross-site request refused", status_code=403)
        if path.startswith("/static") or path in ("/login", "/healthz"):
            return await call_next(request)
        user = current_user(request)
        if not user:
            if path.startswith("/api/"):
                return JSONResponse({"error": "not signed in"}, status_code=401)
            return RedirectResponse("/login?" + urlencode({"next": str(request.url.path)}), status_code=303)
        request.state.user = user
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            if k == "Cache-Control" and request.url.path.startswith("/static"):
                continue
            resp.headers.setdefault(k, v)
        return resp

    def render(request: Request, name: str, **ctx):
        with database.connect() as c:
            last = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            last_ok = c.execute("SELECT finished_at FROM scans WHERE status LIKE 'ok%' ORDER BY id DESC LIMIT 1").fetchone()
            new_count = c.execute("SELECT COUNT(*) FROM findings WHERE status='new'").fetchone()[0]
        stale = not last_ok or datetime.fromisoformat(last_ok[0]) < datetime.now().astimezone() - timedelta(hours=26)
        running = state["scan_thread"] is not None and state["scan_thread"].is_alive()
        return tpl.TemplateResponse(request, name, {"user": getattr(request.state, "user", None), "last_scan": last,
                                                    "stale": stale, "running": running, "nav_new": new_count,
                                                    "path": request.url.path, "today": dbm.today(), **ctx})

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": __version__}

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/", error: str = ""):
        return tpl.TemplateResponse(request, "login.html", {"next": safe_next(next), "error": error, "need_password": bool(cfg.password)})

    @app.post("/login")
    def login(name: str = Form(...), password: str = Form(""), next: str = Form("/")):
        name = name.strip()[:60].replace("|", "")
        if not name:
            return RedirectResponse("/login?error=Enter+your+name", status_code=303)
        if cfg.password and not hmac.compare_digest(password, cfg.password):
            return RedirectResponse("/login?error=Wrong+password&" + urlencode({"next": next}), status_code=303)
        resp = RedirectResponse(safe_next(next), status_code=303)
        resp.set_cookie(COOKIE, sign(name), httponly=True, samesite="lax", max_age=60 * 60 * 24 * 7,
                        secure=cfg.base_url.startswith("https://"))
        return resp

    @app.post("/logout")
    def logout():
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE)
        return resp

    # ---------- dashboard ----------
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request):
        o = ",".join("?" * len(OPEN))
        with database.connect() as c:
            sev = {r["severity"] or "NONE": r["n"] for r in c.execute(
                f"""SELECT cves.severity, COUNT(*) n FROM findings f JOIN cves ON cves.id=f.cve_id
                    WHERE f.status IN ({o}) GROUP BY cves.severity""", OPEN)}
            kev = c.execute(f"SELECT COUNT(*) FROM findings f JOIN cves ON cves.id=f.cve_id WHERE f.status IN ({o}) AND cves.kev=1", OPEN).fetchone()[0]
            overdue = c.execute(f"SELECT COUNT(*) FROM findings WHERE status IN ({o}) AND due_date < ?", (*OPEN, dbm.today())).fetchone()[0]
            status_counts = {r["status"]: r["n"] for r in c.execute("SELECT status, COUNT(*) n FROM findings GROUP BY status")}
            assets_total = c.execute("SELECT COUNT(*), COALESCE(SUM(quantity),0) FROM assets WHERE active=1").fetchone()
            affected = c.execute(f"SELECT COUNT(DISTINCT asset_id) FROM findings WHERE status IN ({o})", OPEN).fetchone()[0]
            oow = c.execute("SELECT COUNT(*) FROM assets WHERE active=1 AND ((warranty_end IS NOT NULL AND warranty_end!='' AND warranty_end < ?) OR (eol_date IS NOT NULL AND eol_date!='' AND eol_date < ?))",
                            (dbm.today(), dbm.today())).fetchone()[0]
            attention = c.execute(f"""SELECT f.*, a.name asset, a.quantity, cves.severity, cves.cvss_score, cves.kev, cves.epss, cves.description
                                     FROM findings f JOIN assets a ON a.id=f.asset_id JOIN cves ON cves.id=f.cve_id
                                     WHERE f.status IN ({o})
                                     ORDER BY cves.kev DESC, CASE cves.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
                                              cves.cvss_score DESC LIMIT 8""", OPEN).fetchall()
            by_cat = c.execute(f"""SELECT a.category, cves.severity, COUNT(*) n FROM findings f JOIN assets a ON a.id=f.asset_id
                                   JOIN cves ON cves.id=f.cve_id WHERE f.status IN ({o}) GROUP BY a.category, cves.severity""", OPEN).fetchall()
            expiring = c.execute("""SELECT f.*, a.name asset FROM findings f JOIN assets a ON a.id=f.asset_id
                                    WHERE f.status='risk_accepted' AND f.accepted_until <= date('now','+30 day')
                                    ORDER BY f.accepted_until LIMIT 5""").fetchall()
            scans = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 14").fetchall()
            advisories = _advisory_rows(c, limit=6)
        cats: dict[str, dict] = {}
        for r in by_cat:
            cats.setdefault(r["category"], {s: 0 for s in SEVERITIES})[r["severity"] or "NONE"] = r["n"]
        cats = dict(sorted(cats.items(), key=lambda kv: -sum(kv[1].values())))
        return render(request, "dashboard.html", sev=sev, kev=kev, overdue=overdue, status_counts=status_counts,
                      assets_total=assets_total, affected=affected, oow=oow, attention=attention, cats=cats,
                      expiring=expiring, scans=list(reversed(scans)), advisories=advisories)

    # ---------- findings ----------
    def query_findings(params: dict):
        where, args = [], []
        status = params.get("status") or "open"
        if status == "open":
            where.append(f"f.status IN ({','.join('?'*len(OPEN))})"); args += OPEN
        elif status == "handled":
            where.append(f"f.status IN ({','.join('?'*len(HANDLED))})"); args += HANDLED
        elif status != "all":
            where.append("f.status = ?"); args.append(status)
        if params.get("severity"):
            where.append("cves.severity = ?"); args.append(params["severity"])
        if params.get("category"):
            where.append("a.category = ?"); args.append(params["category"])
        if params.get("asset"):
            where.append("a.id = ?"); args.append(params["asset"])
        if params.get("kev"):
            where.append("cves.kev = 1")
        if params.get("overdue"):
            where.append("f.due_date < ?"); args.append(dbm.today())
        if params.get("q"):
            like = f"%{params['q']}%"
            where.append("(f.cve_id LIKE ? OR a.name LIKE ? OR a.model LIKE ? OR cves.description LIKE ? OR f.owner LIKE ?)")
            args += [like] * 5
        sql = f"""SELECT f.*, a.name asset, a.model, a.vendor, a.category, a.quantity, a.version, a.version_update, a.warranty_end,
                         cves.severity, cves.cvss_score, cves.kev, cves.kev_due, cves.epss, cves.description, cves.published
                  FROM findings f JOIN assets a ON a.id=f.asset_id JOIN cves ON cves.id=f.cve_id
                  {'WHERE ' + ' AND '.join(where) if where else ''}
                  ORDER BY cves.kev DESC, CASE cves.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
                           cves.cvss_score DESC, f.first_seen DESC LIMIT 2000"""
        with database.connect() as c:
            return c.execute(sql, args).fetchall()

    @app.get("/findings", response_class=HTMLResponse)
    def findings(request: Request):
        params = dict(request.query_params)
        rows = query_findings(params)
        with database.connect() as c:
            assets = c.execute("SELECT id, name FROM assets ORDER BY name").fetchall()
        return render(request, "findings.html", rows=rows, params=params, assets=assets)

    @app.get("/findings.csv")
    def findings_csv(request: Request):
        rows = query_findings(dict(request.query_params))
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["cve", "severity", "cvss", "kev", "epss", "asset", "model", "category", "quantity", "version", "status",
                    "owner", "ticket", "note", "accepted_until", "due_date", "fixed_in", "confidence", "first_seen", "last_seen"])
        for r in rows:
            w.writerow([csv_cell(v) for v in [r["cve_id"], r["severity"], r["cvss_score"], "yes" if r["kev"] else "", r["epss"], r["asset"], r["model"],
                        r["category"], r["quantity"], r["version"], STATUSES[r["status"]]["label"], r["owner"], r["ticket"],
                        r["status_note"], r["accepted_until"], r["due_date"], r["fixed_in"],
                        cpe.CONFIDENCE_LABELS.get(r["confidence"]), r["first_seen"][:10], r["last_seen"][:10]]])
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=vunscan-findings-{dbm.today()}.csv"})

    @app.get("/findings/{fid}", response_class=HTMLResponse)
    def finding_detail(request: Request, fid: int):
        with database.connect() as c:
            f = c.execute("""SELECT f.*, a.name asset, a.model, a.vendor, a.category, a.quantity, a.version, a.version_update,
                                    a.build, a.warranty_end, a.eol_date, a.identifiers, cves.*,
                                    f.id AS fid
                             FROM findings f JOIN assets a ON a.id=f.asset_id JOIN cves ON cves.id=f.cve_id WHERE f.id=?""", (fid,)).fetchone()
            if not f:
                raise HTTPException(404)
            hist = c.execute("SELECT * FROM history WHERE finding_id=? ORDER BY id DESC", (fid,)).fetchall()
            siblings = c.execute("""SELECT f.id, f.status, a.name, a.quantity FROM findings f JOIN assets a ON a.id=f.asset_id
                                    WHERE f.cve_id=? AND f.id != ?""", (f["cve_id"], fid)).fetchall()
        back = safe_next(request.query_params.get("back") or "/findings")
        back_label = {"/": "Overview", "/findings": "Findings"}.get(back.split("?")[0], "Back")
        return render(request, "finding_detail.html", f=f, hist=hist, siblings=siblings, back=back, back_label=back_label)

    @app.post("/api/findings/status")
    async def set_status(request: Request):
        body = await request.json()
        ids = [int(i) for i in body.get("ids", [])]
        status = body.get("status")
        note = (body.get("note") or "").strip()
        until = body.get("accepted_until") or None
        if until:
            try:
                until = date.fromisoformat(str(until)).isoformat()
            except ValueError:
                return JSONResponse({"error": "Expiry must be a date (YYYY-MM-DD)"}, status_code=400)
            if until <= dbm.today():
                return JSONResponse({"error": "Expiry must be in the future"}, status_code=400)
        if status not in STATUSES or not ids:
            return JSONResponse({"error": "pick a status"}, status_code=400)
        if status == "risk_accepted":
            if not until:
                return JSONResponse({"error": "Risk acceptance needs an expiry date"}, status_code=400)
            if not note:
                return JSONResponse({"error": "Risk acceptance needs a justification"}, status_code=400)
            if until > (date.today() + timedelta(days=366)).isoformat():
                return JSONResponse({"error": "Acceptances can last at most one year"}, status_code=400)
        if status in ("not_affected", "mitigated") and not note:
            return JSONResponse({"error": "Add a short note explaining why"}, status_code=400)
        now = dbm.now()
        with database.connect() as c:
            for fid in ids:
                c.execute("""UPDATE findings SET status=?, status_note=?, status_by=?, status_at=?, accepted_until=?,
                             owner=COALESCE(?, owner), ticket=COALESCE(?, ticket) WHERE id=?""",
                          (status, note, request.state.user, now, until if status == "risk_accepted" else None,
                           body.get("owner"), body.get("ticket"), fid))
                label = STATUSES[status]["label"] + (f" until {until}" if status == "risk_accepted" else "")
                c.execute("INSERT INTO history (finding_id, at, actor, action, note) VALUES (?,?,?,?,?)",
                          (fid, now, request.state.user, label, note))
        return {"ok": True, "updated": len(ids)}

    # ---------- inventory ----------
    @app.get("/assets", response_class=HTMLResponse)
    def assets(request: Request, q: str = "", category: str = ""):
        o = ",".join("?" * len(OPEN))
        with database.connect() as c:
            rows = c.execute(f"""SELECT a.*,
                       (SELECT COUNT(*) FROM findings f WHERE f.asset_id=a.id AND f.status IN ({o})) open_n,
                       (SELECT COUNT(*) FROM findings f JOIN cves ON cves.id=f.cve_id WHERE f.asset_id=a.id AND f.status IN ({o}) AND cves.severity='CRITICAL') crit_n,
                       (SELECT COUNT(*) FROM findings f JOIN cves ON cves.id=f.cve_id WHERE f.asset_id=a.id AND f.status IN ({o}) AND cves.kev=1) kev_n
                FROM assets a WHERE (? = '' OR a.category = ?)
                  AND (? = '' OR a.name LIKE ? OR a.model LIKE ? OR a.vendor LIKE ? OR a.location LIKE ?)
                ORDER BY a.category, a.vendor, a.model, a.name""",
                (*OPEN, *OPEN, *OPEN, category, category, q, f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%")).fetchall()
        return render(request, "assets.html", rows=rows, q=q, category=category)

    def asset_form(request: Request, asset=None, error: str = ""):
        prods = catalog.all_products(database)
        return render(request, "asset_form.html", a=asset, error=error, presets=prods,
                      presets_map={p["key"]: p for p in prods})

    @app.get("/assets/new", response_class=HTMLResponse)
    def asset_new(request: Request):
        return asset_form(request)

    @app.get("/assets/{aid}/edit", response_class=HTMLResponse)
    def asset_edit(request: Request, aid: int):
        with database.connect() as c:
            a = c.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
        if not a:
            raise HTTPException(404)
        return asset_form(request, a)

    def _clean_asset(form) -> dict:
        idents = []
        for line in (form.get("identifiers") or "").splitlines():
            if line.strip():
                idents.append(str(cpe.Identity.parse(line)))
        kws = [k.strip() for k in (form.get("keywords") or "").replace("\n", ",").split(",") if k.strip()]
        data = {k: (form.get(k) or "").strip() for k in
                ("name", "category", "vendor", "model", "version", "version_update", "build", "location", "owner",
                 "warranty_end", "eol_date", "notes", "preset")}
        if not data["name"]:
            raise ValueError("Give the asset group a name")
        data["quantity"] = max(1, int(form.get("quantity") or 1))
        data["identifiers"] = json.dumps(idents)
        data["keywords"] = json.dumps(kws)
        data["active"] = 1 if form.get("active", "1") in ("1", "on", "true") else 0
        if not idents and not kws:
            raise ValueError("Add at least one product identifier or keyword - otherwise nothing can be matched")
        return data

    @app.post("/assets")
    async def asset_create(request: Request):
        form = dict(await request.form())
        try:
            data = _clean_asset(form)
        except ValueError as e:
            return asset_form(request, _form_back(form, None), str(e))
        now = dbm.now()
        with database.connect() as c:
            cols = list(data) + ["created_at", "updated_at"]
            c.execute(f"INSERT INTO assets ({','.join(cols)}) VALUES ({','.join('?'*len(cols))})", (*data.values(), now, now))
        return RedirectResponse("/assets?saved=1", status_code=303)

    @app.post("/assets/{aid}")
    async def asset_update(request: Request, aid: int):
        form = dict(await request.form())
        try:
            data = _clean_asset(form)
        except ValueError as e:
            return asset_form(request, _form_back(form, aid), str(e))
        with database.connect() as c:
            c.execute(f"UPDATE assets SET {', '.join(k + '=?' for k in data)}, updated_at=? WHERE id=?",
                      (*data.values(), dbm.now(), aid))
        return RedirectResponse("/assets?saved=1", status_code=303)

    @app.post("/assets/{aid}/delete")
    def asset_delete(aid: int):
        with database.connect() as c:
            c.execute("DELETE FROM assets WHERE id=?", (aid,))
        return RedirectResponse("/assets", status_code=303)

    @app.get("/assets.csv")
    def assets_csv():
        buf = io.StringIO()
        w = csv.writer(buf)
        cols = ["name", "category", "vendor", "model", "quantity", "version", "version_update", "build", "location", "owner",
                "warranty_end", "eol_date", "identifiers", "keywords", "notes"]
        w.writerow(cols)
        with database.connect() as c:
            for a in c.execute("SELECT * FROM assets ORDER BY category, name"):
                w.writerow([csv_cell("; ".join(dbm.loads(a[k])) if k in ("identifiers", "keywords") else a[k]) for k in cols])
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": "attachment; filename=vunscan-inventory.csv"})

    @app.post("/assets/import")
    async def assets_import(request: Request, file: UploadFile):
        text = (await file.read()).decode("utf-8-sig")
        added, skipped, errors = import_csv(database, text)
        return RedirectResponse("/assets?" + urlencode({"imported": added, "skipped": skipped, "errors": "; ".join(errors[:5])}), status_code=303)

    # ---------- add-anything (dashboard sheet) ----------
    @app.get("/api/catalog")
    def api_catalog():
        return {"products": [{k: p.get(k) for k in ("key", "label", "category", "vendor", "identifiers", "keywords",
                                                       "version_hint", "builtin", "hw")} for p in catalog.all_products(database)]}

    @app.post("/api/assets/quick")
    async def api_asset_quick(request: Request):
        b = await request.json()
        prod = catalog.find(database, b.get("product") or "")
        if not prod:
            return JSONResponse({"error": "Pick a product type first"}, status_code=400)
        name = (b.get("name") or "").strip() or prod["label"]
        model = (b.get("model") or "").strip()
        idents = presets.expand(prod, model, "", "")
        try:
            idents = [str(cpe.Identity.parse(i)) for i in idents]
            qty = max(1, int(b.get("quantity") or 1))
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        if not idents and not prod["keywords"]:
            return JSONResponse({"error": "This product type has nothing to match on"}, status_code=400)
        now = dbm.now()
        with database.connect() as c:
            aid = c.execute("""INSERT INTO assets (name, category, vendor, model, quantity, version, version_update, build,
                               location, identifiers, keywords, preset, created_at, updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            (name, prod["category"], prod["vendor"], model, qty, (b.get("version") or "").strip(),
                             (b.get("version_update") or "").strip(), (b.get("build") or "").strip(),
                             (b.get("location") or "").strip(), json.dumps(idents), json.dumps(prod["keywords"]),
                             prod["key"], now, now)).lastrowid
        return {"ok": True, "id": aid, "identifiers": idents}

    @app.post("/api/products")
    async def api_product_create(request: Request):
        b = await request.json()
        label = (b.get("label") or "").strip()
        if not label:
            return JSONResponse({"error": "Give the product a name"}, status_code=400)
        try:
            idents = [str(cpe.Identity.parse(i)).split("@")[0] for i in b.get("identifiers", []) if i.strip()]
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        kws = [k.strip() for k in b.get("keywords", []) if k.strip()]
        if not idents and not kws:
            return JSONResponse({"error": "Add at least one identifier or keyword"}, status_code=400)
        # "Matches model text": plain words separated by |, never a user regex (ReDoS).
        match = "|".join(re.escape(m.strip().lower()) for m in (b.get("match") or "").split("|") if m.strip())[:300]
        key = catalog.slug(label)
        with database.connect() as c:
            if c.execute("SELECT 1 FROM products WHERE key=?", (key,)).fetchone() or catalog.find(database, key):
                return JSONResponse({"error": "A product with that name already exists"}, status_code=400)
            c.execute("""INSERT INTO products (key, label, category, vendor, match, identifiers, keywords, version_hint,
                         created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                      (key, label, b.get("category") or "Other", (b.get("vendor") or "").strip(), match,
                       json.dumps(idents), json.dumps(kws), (b.get("version_hint") or "").strip(),
                       request.state.user, dbm.now()))
        return {"ok": True, "key": key}

    @app.delete("/api/products/{pid}")
    def api_product_delete(pid: int):
        with database.connect() as c:
            c.execute("DELETE FROM products WHERE id=?", (pid,))
        return {"ok": True}

    @app.post("/api/feeds")
    async def api_feed_create(request: Request):
        from .sources import advisories as adv
        b = await request.json()
        url = (b.get("url") or "").strip()[:1000]
        if not url.startswith("https://"):
            return JSONResponse({"error": "Feed URL must start with https://"}, status_code=400)
        try:
            items = adv.parse(Feeds(cfg).fetch_url(url))
        except UnsafeURL as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        except httpx.HTTPStatusError as e:
            return JSONResponse({"error": f"The server answered HTTP {e.response.status_code}"}, status_code=400)
        except httpx.HTTPError:
            return JSONResponse({"error": "Could not connect to that address"}, status_code=400)
        except Exception:  # noqa: BLE001 - parse errors etc.; details are not echoed back
            return JSONResponse({"error": "That address did not return a valid RSS or Atom feed"}, status_code=400)
        name = (b.get("name") or "").strip()[:80] or (urlsplit(url).hostname or "feed")
        try:
            with database.connect() as c:
                c.execute("INSERT INTO feeds (name, url, vendor, created_by, created_at) VALUES (?,?,?,?,?)",
                          (name, url, (b.get("vendor") or "").strip().lower(), request.state.user, dbm.now()))
        except Exception:  # noqa: BLE001
            return JSONResponse({"error": "That feed is already added"}, status_code=400)
        return {"ok": True, "items": len(items), "sample": [i["title"] for i in items[:3]]}

    @app.post("/api/feeds/{fid}/toggle")
    def api_feed_toggle(fid: int):
        with database.connect() as c:
            c.execute("UPDATE feeds SET enabled = 1 - enabled WHERE id=?", (fid,))
        return {"ok": True}

    @app.delete("/api/feeds/{fid}")
    def api_feed_delete(fid: int):
        with database.connect() as c:
            c.execute("DELETE FROM feeds WHERE id=?", (fid,))
        return {"ok": True}

    @app.post("/api/advisories/{aid}/dismiss")
    def api_advisory_dismiss(aid: int):
        with database.connect() as c:
            c.execute("UPDATE advisories SET dismissed=1 WHERE id=?", (aid,))
        return {"ok": True}

    @app.get("/sources", response_class=HTMLResponse)
    def sources(request: Request):
        with database.connect() as c:
            feeds = c.execute("""SELECT f.*, (SELECT COUNT(*) FROM advisories a WHERE a.feed_id=f.id) n,
                                        (SELECT COUNT(*) FROM advisories a WHERE a.feed_id=f.id AND a.asset_ids != '[]') hits
                                 FROM feeds f ORDER BY f.id""").fetchall()
            advisories = _advisory_rows(c, limit=50, include_dismissed=True)
        return render(request, "sources.html", feeds=feeds, advisories=advisories,
                      products=[p for p in catalog.all_products(database) if not p["builtin"]])

    # ---------- scans / settings ----------
    @app.get("/scans", response_class=HTMLResponse)
    def scans(request: Request):
        with database.connect() as c:
            rows = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 60").fetchall()
        return render(request, "scans.html", rows=rows)

    @app.post("/scans/run")
    def scan_run():
        if state["scan_thread"] and state["scan_thread"].is_alive():
            return RedirectResponse("/scans", status_code=303)

        def job():
            try:
                Scanner(cfg, database).run(trigger="manual")
            except ScanError:
                pass
        state["scan_thread"] = threading.Thread(target=job, daemon=True)
        state["scan_thread"].start()
        return RedirectResponse("/scans?started=1", status_code=303)

    @app.get("/api/scan-status")
    def scan_status():
        with database.connect() as c:
            last = c.execute("SELECT id, status, started_at, finished_at FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        running = state["scan_thread"] is not None and state["scan_thread"].is_alive()
        return {"running": running, "last": dict(last) if last else None}

    @app.get("/settings", response_class=HTMLResponse)
    def settings(request: Request, sent: str = "", error: str = ""):
        with database.connect() as c:
            feeds = [{"name": f["name"], "host": urlsplit(f["url"]).hostname or f["url"]}
                     for f in c.execute("SELECT name, url FROM feeds WHERE enabled=1 ORDER BY name")
                     if f["url"].startswith("https://")]   # only real outbound calls
        return render(request, "settings.html", sent=sent, error=error, presets=catalog.all_products(database), feeds=feeds)

    @app.post("/settings/test-email")
    def test_email(request: Request):
        with database.connect() as c:
            ids = [r[0] for r in c.execute(f"SELECT id FROM findings WHERE status IN ({','.join('?'*len(OPEN))}) LIMIT 6", OPEN)]
        try:
            subject, html, text = notifier.render_digest(cfg, database, ids)
            notifier.send(cfg, "[TEST] " + subject, html, text)
        except Exception as e:  # noqa: BLE001
            return RedirectResponse("/settings?" + urlencode({"error": str(e)}), status_code=303)
        return RedirectResponse("/settings?sent=1", status_code=303)

    @app.get("/email/preview", response_class=HTMLResponse)
    def email_preview(kind: str = "digest"):
        # Email HTML must use inline styles (mail clients ignore stylesheets), so this page alone gets a
        # CSP that allows inline styles - and no scripts at all.
        csp = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"}
        if kind == "failure":
            html = notifier.render_failure(cfg, {"scan_id": 42, "error": "Could not fetch cpe:o:cisco:nx-os from NVD: ConnectTimeout"},
                                           "06:30:01  Scan #42 started (scheduled)\n06:30:31  SCAN FAILED")[1]
            return HTMLResponse(html, headers=csp)
        with database.connect() as c:
            ids = [r[0] for r in c.execute(f"SELECT id FROM findings WHERE status IN ({','.join('?'*len(OPEN))}) LIMIT 6", OPEN)]
        return HTMLResponse(notifier.render_digest(cfg, database, ids, {"scan_id": 0})[1], headers=csp)

    @app.get("/api/cpe-search")
    def cpe_search(q: str):
        try:
            return {"results": Feeds(cfg).search_cpe(q)}
        except Exception as e:  # noqa: BLE001
            return JSONResponse({"error": f"NVD lookup failed: {e}"}, status_code=502)

    return app


def import_csv(database: dbm.Database, text: str) -> tuple[int, int, list[str]]:
    """Import rows. Columns: name,category,vendor,model,quantity,version,version_update,build,location,owner,
    warranty_end,eol_date,identifiers,keywords,notes. Only vendor+model are required: identifiers are guessed
    from presets when blank. Rows with the same vendor/model/version are merged into one group (quantity summed)."""
    reader = csv.DictReader(io.StringIO(text))
    added = skipped = 0
    errors: list[str] = []
    groups: dict[tuple, dict] = {}
    for n, row in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        vendor, model = row.get("vendor", ""), row.get("model", "")
        if not (vendor or model):
            skipped += 1
            continue
        key = (vendor.lower(), model.lower(), row.get("version", "").lower(), row.get("version_update", "").lower(),
               row.get("location", "").lower(), row.get("name", "").lower())
        if key in groups:
            groups[key]["quantity"] += int(row.get("quantity") or 1)
            continue
        groups[key] = dict(row, quantity=int(row.get("quantity") or 1), _line=n)
    now = dbm.now()
    with database.connect() as c:
        for g in groups.values():
            preset = catalog.guess(database, g.get("vendor", ""), g.get("model", ""))
            idents = [s.strip() for s in g.get("identifiers", "").split(";") if s.strip()]
            kws = [s.strip() for s in g.get("keywords", "").split(";") if s.strip()]
            if not idents and preset:
                idents = presets.expand(preset, g.get("model", ""), "", "")
            if not kws and preset:
                kws = list(preset["keywords"])
            try:
                idents = [str(cpe.Identity.parse(i)) for i in idents]
            except ValueError as e:
                errors.append(f"line {g['_line']}: {e}")
                continue
            if not idents and not kws:
                errors.append(f"line {g['_line']}: no preset for {g.get('vendor')} {g.get('model')} - add identifiers")
                continue
            name = g.get("name") or f"{g.get('vendor', '')} {g.get('model', '')}".strip()
            c.execute("""INSERT INTO assets (name, category, vendor, model, quantity, version, version_update, build, location,
                         owner, warranty_end, eol_date, notes, identifiers, keywords, preset, created_at, updated_at)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (name, g.get("category") or (preset or {}).get("category", "Other"), g.get("vendor", ""), g.get("model", ""),
                       g["quantity"], g.get("version", ""), g.get("version_update", ""), g.get("build", ""), g.get("location", ""),
                       g.get("owner", ""), g.get("warranty_end") or None, g.get("eol_date") or None, g.get("notes", ""),
                       json.dumps(idents), json.dumps(kws), (preset or {}).get("key", ""), now, now))
            added += 1
    return added, skipped, errors


def _advisory_rows(c, limit=6, include_dismissed=False):
    rows = c.execute(f"""SELECT a.*, f.name feed FROM advisories a JOIN feeds f ON f.id=a.feed_id
                         WHERE a.asset_ids != '[]' {'' if include_dismissed else 'AND a.dismissed=0'}
                         ORDER BY a.first_seen DESC, a.id DESC LIMIT ?""", (limit,)).fetchall()
    names = {r["id"]: r["name"] for r in c.execute("SELECT id, name FROM assets")}
    out = []
    for r in rows:
        d = dict(r)
        d["assets"] = [names[i] for i in json.loads(r["asset_ids"]) if i in names]
        d["cve_list"] = [x for x in r["cves"].split(",") if x]
        out.append(d)
    return out


def _form_back(form: dict, aid) -> dict:
    """Re-display a rejected form with what the user typed."""
    ids = [l.strip() for l in (form.get("identifiers") or "").splitlines() if l.strip()]
    kws = [k.strip() for k in (form.get("keywords") or "").split(",") if k.strip()]
    return {**form, "id": aid, "identifiers": json.dumps(ids), "keywords": json.dumps(kws),
            "active": form.get("active") == "1"}


def _ago(value: str | None) -> str:
    if not value:
        return "never"
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return value
    if dt.tzinfo is None:
        dt = dt.astimezone()
    secs = (datetime.now().astimezone() - dt).total_seconds()
    if secs < 90:
        return "just now"
    if secs < 3600:
        return f"{int(secs // 60)} min ago"
    if secs < 86400 * 2:
        return f"{int(secs // 3600)} h ago"
    return f"{int(secs // 86400)} days ago"
