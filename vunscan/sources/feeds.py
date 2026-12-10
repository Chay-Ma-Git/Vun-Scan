"""Clients for the public feeds. Only product names (vendor:product) and CVE IDs
are ever sent out; nothing about your assets leaves the server."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import url2pathname

import httpx

from ..config import Config
from .. import names
from ..security import check_public_https, public_only_client, tls_context

NVD_CVES = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CPES = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
UA = "VunScan/0.1 (internal vulnerability inventory)"


PAGE_OVERLAP = 50


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class SearchUnavailable(Exception):
    """The product search could not be made (offline copy), as opposed to a search that found nothing."""


class Feeds:
    def __init__(self, cfg: Config, log=print):
        self.cfg = cfg
        self.log = log
        self.offline = Path(cfg.offline_fixtures) if cfg.offline_fixtures else None
        self._client = None
        self._feed_client = None
        self._last_nvd = 0.0

    # ---- http -----------------------------------------------------------
    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            kw = {"timeout": 60, "headers": {"User-Agent": UA}, "follow_redirects": True}
            if self.cfg.proxy:
                kw["proxy"] = self.cfg.proxy
            kw["verify"] = tls_context(self.cfg.ca_bundle)
            self._client = httpx.Client(**kw)
        return self._client

    @property
    def feed_client(self) -> httpx.Client:
        """For URLs an admin typed in. Without a proxy, connections can only reach public addresses
        (checked before connecting). With a proxy, the proxy connects; its own rules apply."""
        if self.cfg.proxy:
            return self.client
        if self._feed_client is None:
            self._feed_client = public_only_client(timeout=60, headers={"User-Agent": UA},
                                                   verify=tls_context(self.cfg.ca_bundle))
        return self._feed_client

    def _nvd_get(self, url: str, params: dict, attempts: int = 5) -> dict:
        # NVD: 5 requests / 30 s without a key, 50 with one.
        gap = 0.7 if self.cfg.nvd_api_key else 6.5
        headers = {"apiKey": self.cfg.nvd_api_key} if self.cfg.nvd_api_key else {}
        for attempt in range(attempts):
            last = attempt == attempts - 1
            wait = self._last_nvd + gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last_nvd = time.monotonic()
            try:
                r = self.client.get(url, params=params, headers=headers)
            except httpx.HTTPError as e:
                if last:
                    raise
                self.log(f"NVD request failed ({e}); retrying")
                time.sleep(10 * (attempt + 1))
                continue
            if r.status_code in (403, 429, 500, 502, 503, 504) and not last:
                # rate limit, or NVD's routine 5xx hiccups: wait and try again rather than fail the scan
                self.log(f"NVD answered {r.status_code}; backing off")
                time.sleep(30 * (attempt + 1))
                continue
            r.raise_for_status()
            return r.json()
        raise RuntimeError(f"NVD did not respond after {attempts} attempts")

    def _get(self, url: str, attempts: int = 3, **kw) -> httpx.Response:
        """GET with a few retries on a dropped connection or a 5xx, so one hiccup doesn't fail a scan."""
        for attempt in range(attempts):
            last = attempt == attempts - 1
            try:
                r = self.client.get(url, **kw)
            except httpx.HTTPError as e:
                if last:
                    raise
                self.log(f"{httpx.URL(url).host} request failed ({e}); retrying")
            else:
                if r.status_code < 500 or last:
                    r.raise_for_status()
                    return r
                self.log(f"{httpx.URL(url).host} answered {r.status_code}; retrying")
            time.sleep(5 * (attempt + 1))
        raise RuntimeError("unreachable")

    # ---- NVD CVEs -------------------------------------------------------
    def cves_for_product(self, match_string: str, since: datetime | None) -> list[dict]:
        """All CVEs whose configurations mention the product (optionally modified since)."""
        if self.offline:
            return self._offline_cves(lambda v: match_string.lower() in json.dumps(v.get("configurations", [])).lower())
        # On an incremental fetch, keep rejected CVEs: that update is how an open finding learns it was rejected.
        params = {"virtualMatchString": match_string} | ({} if since else {"noRejected": ""})
        return self._paged(params, since)

    def cves_for_keyword(self, keyword: str, since: datetime, by: str = "pub") -> list[dict]:
        """First sync: CVEs published since the lookback (by="pub"). Later: CVEs changed since (by="mod"),
        so a CVE that NVD analyses or rejects weeks after publication is refreshed too."""
        if self.offline:
            kw = keyword.lower()
            return self._offline_cves(lambda v: any(kw in d.get("value", "").lower() for d in v.get("descriptions", [])))
        # keywordExactMatch: the words as one phrase, as offline. Without it NVD wants each word anywhere in the
        # text, so "Secure Connect Gateway" also matched unrelated "secure ... gateway ... connect" CVEs.
        params = {"keywordSearch": keyword, "keywordExactMatch": ""} | ({"noRejected": ""} if by == "pub" else {})
        return self._paged(params, since, by=by)

    def cve_by_id(self, cve_id: str) -> dict | None:
        if self.offline:
            return next(iter(self._offline_cves(lambda v: v.get("id") == cve_id)), None)
        data = self._nvd_get(NVD_CVES, {"cveId": cve_id})
        return next((v["cve"] for v in data.get("vulnerabilities", [])), None)

    def _paged(self, base: dict, since: datetime | None, by: str = "mod") -> list[dict]:
        windows: list[tuple[datetime, datetime] | None] = [None]
        if since:
            end = datetime.now(timezone.utc)
            windows, start = [], since
            while start < end:  # NVD allows at most 120 days per date window
                stop = min(start + timedelta(days=119), end)
                windows.append((start, stop))
                start = stop
        out: list[dict] = []
        for win in windows:
            params = dict(base)
            if win:
                a, b = ("lastModStartDate", "lastModEndDate") if by == "mod" else ("pubStartDate", "pubEndDate")
                params[a], params[b] = _iso(win[0]), _iso(win[1])
            start_index = 0
            while True:
                params.update(startIndex=start_index, resultsPerPage=2000)
                data = self._nvd_get(NVD_CVES, params)
                out.extend(v["cve"] for v in data.get("vulnerabilities", []))
                per_page = data.get("resultsPerPage", 0)
                if not per_page or start_index + per_page >= data.get("totalResults", 0):
                    break
                # Pages overlap a little: a record changed while the pages are read moves out of this date
                # window, and every later record moves up one place; without the overlap one would be skipped.
                start_index += max(per_page - PAGE_OVERLAP, 1)
        unique = {}
        for cve in out:
            unique[cve["id"]] = cve
        return list(unique.values())

    def search_cpe(self, keyword: str, interactive: bool = False) -> list[dict]:
        if self.offline:
            # Never answer "nothing found" for a search that was not made.
            raise SearchUnavailable("NVD search is not available here: this copy of VunScan uses offline test data.")
        # From the web page: one try, no back-off sleeps that would hold a server thread for minutes.
        data = self._nvd_get(NVD_CPES, {"keywordSearch": keyword, "resultsPerPage": 50}, attempts=1 if interactive else 5)
        seen, out = set(), []
        for p in data.get("products", []):
            c = p["cpe"]
            f = c["cpeName"].split(":")
            key = ":".join(f[2:5])
            if key in seen or c.get("deprecated"):
                continue
            seen.add(key)
            title = next((t["title"] for t in c.get("titles", []) if t.get("lang") == "en"), key)
            out.append({"key": key, "title": title, "name": names.product_name(key), "kind": names.kind(key),
                        "vendor": names.vendor_name(f[3])})
        return out

    def count_cves(self, key: str) -> int:
        """How many CVEs NVD links to a product ("a:ui:unifi_os"): evidence that a picked product is the right one."""
        if self.offline:
            raise SearchUnavailable("NVD search is not available here: this copy of VunScan uses offline test data.")
        part, vendor, product = key.split(":")[:3]
        data = self._nvd_get(NVD_CVES, {"virtualMatchString": f"cpe:2.3:{part}:{vendor}:{product}", "resultsPerPage": 1},
                             attempts=1)
        return int(data.get("totalResults", 0))

    def _offline_cves(self, pred) -> list[dict]:
        out = []
        for f in sorted((self.offline / "nvd").glob("*.json")):
            data = json.loads(f.read_text(encoding="utf-8"))
            out.extend(v["cve"] for v in data.get("vulnerabilities", []) if pred(v["cve"]))
        return out

    # ---- vendor advisory feeds -------------------------------------------
    def fetch_url(self, url: str, max_bytes: int = 8 * 1024 * 1024) -> bytes:
        """Fetch a user-supplied feed URL. Every hop (including redirects) must be public https."""
        if self.offline:
            if url.startswith("file://"):        # demo / tests only
                return Path(url2pathname(urlsplit(url).path)).read_bytes()   # file:///D:/x -> D:\x on Windows
            raise RuntimeError("offline mode: only file:// feeds can be read")
        for _ in range(5):
            check_public_https(url, proxy_configured=bool(self.cfg.proxy))
            with self.feed_client.stream("GET", url, follow_redirects=False) as r:
                if r.is_redirect:
                    url = str(r.url.join(r.headers.get("location", "")))
                    continue
                r.raise_for_status()
                buf = bytearray()
                for chunk in r.iter_bytes():
                    buf += chunk
                    if len(buf) > max_bytes:
                        raise ValueError("feed is larger than 8 MB")
                return bytes(buf)
        raise ValueError("too many redirects")

    # ---- enrichment -----------------------------------------------------
    def kev(self) -> dict[str, dict]:
        if self.offline:
            p = self.offline / "kev.json"
            data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"vulnerabilities": []}
        else:
            r = self._get(KEV_URL)
            r.raise_for_status()
            data = r.json()
        return {v["cveID"]: v for v in data.get("vulnerabilities", [])}

    def epss(self, cve_ids: list[str]) -> dict[str, tuple[float, float]]:
        out: dict[str, tuple[float, float]] = {}
        if self.offline:
            p = self.offline / "epss.json"
            data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
            return {k: tuple(v) for k, v in data.items() if k in cve_ids}
        for i in range(0, len(cve_ids), 100):
            chunk = [c for c in cve_ids[i:i + 100] if c.startswith("CVE-")]
            if not chunk:
                continue
            r = self._get(EPSS_URL, params={"cve": ",".join(chunk), "limit": 100})
            for row in r.json().get("data", []):
                out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        return out

    # ---- OSV (VunScan's own Python packages) ---------------------------
    def osv(self, pkgs: list[tuple[str, str]]) -> list[tuple[str, str, dict]]:
        """[(package, version, vuln)] for vulnerable installed packages. Sends package names + versions only."""
        if self.offline:
            p = self.offline / "osv.json"
            data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
            return [(n, v, vuln) for n, v in pkgs for vuln in data.get(n.lower(), []) if _osv_affects(vuln, n, v)]
        hits: list[tuple[str, str, str]] = []
        for i in range(0, len(pkgs), 500):
            chunk = pkgs[i:i + 500]
            body = {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in chunk]}
            r = self.client.post(OSV_BATCH, json=body)
            r.raise_for_status()
            for (n, v), res in zip(chunk, r.json().get("results", [])):
                hits += [(n, v, x["id"]) for x in res.get("vulns", [])]
        out = []
        for n, v, vid in hits:
            r = self.client.get(OSV_VULN + vid)
            r.raise_for_status()
            out.append((n, v, r.json()))
        return out


def _osv_affects(vuln: dict, name: str, version: str) -> bool:
    """Offline fixtures only: evaluate OSV ECOSYSTEM ranges locally (the live API does this server-side)."""
    from ..versions import compare
    for aff in vuln.get("affected", []):
        if (aff.get("package") or {}).get("name", "").lower() != name.lower():
            continue
        if version in aff.get("versions", []):
            return True
        for rng in aff.get("ranges", []):
            lo, hi = "0", None
            for e in rng.get("events", []):
                lo = e.get("introduced", lo)
                hi = e.get("fixed", hi)
            if compare(version, lo) >= 0 and (hi is None or compare(version, hi) < 0):
                return True
    return False
