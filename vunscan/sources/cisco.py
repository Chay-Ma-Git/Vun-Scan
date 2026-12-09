"""Cisco PSIRT openVuln API: Cisco's own answer to "is this software version affected?".

NVD's ranges for Cisco software are often incomplete; Cisco checks each release train
itself. Used only when API credentials are configured (apiconsole.cisco.com, a Service
app with the Client Credentials grant and the "Cisco PSIRT openVuln API").

Limits: about 5 calls a second and 30 a minute, so calls are spaced 2.1 s apart and
each (OS, version, platform) is asked once per scan.
"""
from __future__ import annotations

import re
import time

import httpx

from ..config import Config
from ..security import tls_context
from .feeds import UA

TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
API = "https://apix.cisco.com/security/advisories/v2"
GAP = 2.1   # seconds between calls: stays under 30 a minute
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")

# CPE product (vendor cisco) -> openVuln OSType. UCS Manager, CIMC and Intersight are not
# OSTypes in openVuln, so those stay with NVD.
OS_TYPES = {
    "nx-os": "nxos",
    "ios": "ios",
    "ios_xe": "iosxe",
    "adaptive_security_appliance_software": "asa",
    "firepower_threat_defense": "ftd",
    "secure_firewall_threat_defense": "ftd",
    "firepower_management_center": "fmc",
    "secure_firewall_management_center": "fmc",
    "fxos": "fxos",
    "firepower_extensible_operating_system": "fxos",
}
# platformAlias narrows NX-OS / ASA / FTD / FXOS answers to one hardware family.
PLATFORMS = [
    (re.compile(r"^mds_?9"), "MDS9000"),
    (re.compile(r"^nexus_?9|^n9k"), "NEXUS9000"),
    (re.compile(r"^nexus_?7|^n7k"), "NEXUS7000"),
    (re.compile(r"^nexus_?6|^n6k"), "NEXUS6000"),
    (re.compile(r"^nexus_?5|^n5k"), "NEXUS5000"),
    (re.compile(r"^nexus_?3|^n3k"), "NEXUS3000"),
    (re.compile(r"^nexus_?1000v"), "NEXUS1000V"),
]
PLATFORM_OS = {"nxos", "asa", "ftd", "fxos"}
SIR = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "informational": "NONE"}


class CiscoError(RuntimeError):
    def __init__(self, msg: str, final: bool = False):
        super().__init__(msg)
        self.final = final   # True: every further call would fail the same way


def queries(identities) -> list[tuple[str, str, str]]:
    """(os_type, version, platformAlias) for an asset's identities; empty when nothing applies."""
    platform = ""
    for i in identities:
        if i.part == "h" and i.vendor == "cisco":
            platform = next((alias for rx, alias in PLATFORMS if rx.search(i.product)), platform)
    out = []
    for i in identities:
        os_type = OS_TYPES.get(i.product) if i.vendor == "cisco" and i.part != "h" else None
        if os_type and i.version and i.version != "*":
            out.append((os_type, i.version.replace("\\", ""), platform if os_type in PLATFORM_OS else ""))
    return out


def _list(v) -> list[str]:
    if isinstance(v, str):
        v = [v]
    return [str(x).strip() for x in (v or []) if str(x).strip() and str(x).strip().upper() != "NA"]


def parse(data: dict) -> list[dict]:
    """openVuln JSON -> advisories. 'Not affected' answers (errorCode) give an empty list."""
    out = []
    for a in data.get("advisories") or []:
        if not isinstance(a, dict):
            continue
        try:
            score = float(a.get("cvssBaseScore"))
        except (TypeError, ValueError):
            score = None
        out.append({
            "id": str(a.get("advisoryId", ""))[:120],
            "title": str(a.get("advisoryTitle", ""))[:400],
            "url": str(a.get("publicationUrl", ""))[:1000],
            "cves": [c.upper() for c in _list(a.get("cves")) if CVE_RE.match(c.upper())],
            "first_fixed": ", ".join(_list(a.get("firstFixed")))[:200],
            "severity": SIR.get(str(a.get("sir", "")).lower(), ""),
            "score": score,
            "published": str(a.get("firstPublished", ""))[:40],
            "updated": str(a.get("lastUpdated", ""))[:40],
        })
    return out


class OpenVuln:
    def __init__(self, cfg: Config, log=print, client: httpx.Client | None = None):
        self.cfg = cfg
        self.log = log
        self._client = client
        self._token = ""
        self._token_until = 0.0
        self._last = 0.0
        self._cache: dict[tuple[str, str, str], list[dict]] = {}

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.cisco_client_id and self.cfg.cisco_client_secret)

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            kw = {"timeout": 60, "headers": {"User-Agent": UA}}
            if self.cfg.proxy:
                kw["proxy"] = self.cfg.proxy
            kw["verify"] = tls_context(self.cfg.ca_bundle)
            self._client = httpx.Client(**kw)
        return self._client

    def _wait(self) -> None:
        wait = self._last + GAP - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    def token(self) -> str:
        if self._token and time.monotonic() < self._token_until:
            return self._token
        # Credentials go in the form body, never the URL: URLs end up in error text, logs and proxies.
        r = self.client.post(TOKEN_URL, data={"grant_type": "client_credentials",
                                              "client_id": self.cfg.cisco_client_id,
                                              "client_secret": self.cfg.cisco_client_secret})
        if r.status_code in (400, 401, 403):
            raise CiscoError(f"Cisco refused the API credentials (HTTP {r.status_code}); check cisco_client_id/secret", final=True)
        r.raise_for_status()
        body = r.json()
        self._token = body.get("access_token", "")
        if not self._token:
            raise CiscoError("Cisco's token answer had no access_token")
        self._token_until = time.monotonic() + max(60, int(body.get("expires_in", 3599))) - 60
        return self._token

    def advisories(self, os_type: str, version: str, platform: str = "") -> list[dict]:
        key = (os_type, version, platform)
        if key in self._cache:
            return self._cache[key]
        params = {"version": version}
        if platform:
            params["platformAlias"] = platform
        for attempt in range(4):
            self._wait()
            r = self.client.get(f"{API}/OSType/{os_type}", params=params,
                                headers={"Authorization": f"Bearer {self.token()}", "Accept": "application/json"})
            if r.status_code == 401 and attempt == 0:   # token revoked early: get a new one once
                self._token = ""
                continue
            if r.status_code in (429, 503):
                try:
                    pause = min(120.0, float(r.headers.get("Retry-After", "")))
                except ValueError:
                    pause = 30.0 * (attempt + 1)
                self.log(f"Cisco openVuln rate limited ({r.status_code}); waiting {pause:.0f} s")
                time.sleep(pause)
                continue
            if r.status_code == 404:   # NO_DATA_FOUND: no advisory affects this version
                self._cache[key] = []
                return []
            if r.status_code in (400, 406):
                raise CiscoError(f"Cisco does not recognise {os_type} version '{version}' (HTTP {r.status_code})")
            r.raise_for_status()
            self._cache[key] = parse(r.json())
            return self._cache[key]
        raise CiscoError("Cisco openVuln kept rate limiting; try again later")
