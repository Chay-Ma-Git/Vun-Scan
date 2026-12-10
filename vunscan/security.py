"""Small, dependency-free security helpers shared by the web app, feeds and exports."""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from urllib.parse import urlsplit, urlunsplit

WEAK_SECRETS = {"", "change-me", "CHANGE-ME-to-a-long-random-string", "demo-only"}

SECURITY_HEADERS = {
    # Everything is served from this server: no inline scripts or styles, no framing.
    "Content-Security-Policy": ("default-src 'self'; script-src 'self'; style-src 'self'; "
                                "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
                                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}


def safe_url(url: str | None) -> str:
    """Only http(s) links are rendered; anything else (javascript:, data:, ...) becomes inert."""
    u = (url or "").strip()
    return u if u.lower().startswith(("https://", "http://")) else "#"


def safe_next(target: str | None) -> str:
    """Post-login redirect target: a local path only (blocks //evil.example and /\\evil.example)."""
    t = (target or "").strip()
    # Browsers drop tabs/newlines and treat "\\" as "/", so "/\t/evil" or "/\\evil" would become "//evil".
    if not t.startswith("/") or t.startswith("//") or "\\" in t or any(ord(c) < 0x21 for c in t):
        return "/"
    return t


def csv_cell(v):
    """Neutralise spreadsheet formulas in exported CSV cells (CSV/formula injection)."""
    if isinstance(v, str):
        # Excel set to ";" as the list separator splits a cell at ";": neutralise each piece's start too
        v = re.sub(r";(\s*[=+\-@])", r";'\1", v)
        if v[:1] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + v
    return v


def redact_url(url: str) -> str:
    """scheme://host/path - drops credentials and query strings (which may hold tokens) for logs."""
    try:
        p = urlsplit(url)
        host = p.hostname or ""
        if ":" in host:
            host = f"[{host}]"   # IPv6
        if p.port:
            host += f":{p.port}"
        return urlunsplit((p.scheme, host, p.path, "", ""))
    except ValueError:
        return "<invalid url>"


def tls_context(ca_bundle: str = "") -> ssl.SSLContext:
    """Certificates trusted for outbound HTTPS and SMTP: the operating system's store (on Windows the
    certificate store, so a corporate CA pushed by Group Policy just works), Mozilla's list from certifi
    (a new server may not have downloaded every root yet), and ca_bundle if set. ca_bundle adds to
    these; it does not replace them."""
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except (ImportError, OSError):
        pass
    if ca_bundle:
        ctx.load_verify_locations(ca_bundle)
    return ctx


_URL_IN_TEXT = re.compile(r"[a-z][a-z0-9+.-]*://[^\s'\"<>]+", re.I)


def scrub(text: str) -> str:
    """Redact every URL inside free text (exception messages) before it is logged, shown or emailed."""
    return _URL_IN_TEXT.sub(lambda m: redact_url(m.group(0)), str(text))


class UnsafeURL(ValueError):
    pass


def check_peer(addr: str, host: str) -> None:
    """The address actually connected to must be public too: a name that resolved to a public
    address for the check and to an internal one for the connection (DNS rebinding) is refused."""
    a = ipaddress.ip_address(addr.split("%")[0])
    if not a.is_global or a.is_multicast:
        raise UnsafeURL(f"{host} connected to an internal or reserved address; only public feeds are allowed")


def public_only_client(**kw):
    """An httpx client that can only open connections to public addresses.

    The name is resolved and every address checked *before* the connection opens, and the
    connection goes to the checked address, so a name that changes its answer between the check
    and the connection (DNS rebinding) reaches nothing internal. TLS still verifies the
    certificate against the host name. Not for use with a proxy: there the proxy connects.
    """
    import httpcore
    import httpx

    class _PublicOnly(httpcore.SyncBackend):
        def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            try:
                found = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
            except socket.gaierror:
                raise UnsafeURL(f"cannot resolve {host}") from None
            addrs = list(dict.fromkeys(ai[4][0] for ai in found))
            for a in addrs:
                check_peer(a, host)
            err = None
            for a in addrs:
                try:
                    return super().connect_tcp(a.split("%")[0], port, timeout, local_address, socket_options)
                except httpcore.ConnectError as e:
                    err = e
            raise err or httpcore.ConnectError(f"cannot connect to {host}")

    transport = httpx.HTTPTransport(verify=kw.pop("verify", True), trust_env=False)
    transport._pool._network_backend = _PublicOnly()   # httpx/httpcore are pinned; a test checks this hook
    return httpx.Client(transport=transport, trust_env=False, **kw)


def check_public_https(url: str, *, proxy_configured: bool) -> None:
    """Refuse URLs that would make the server reach into the internal network (SSRF).

    The host must resolve only to public addresses. When an outbound proxy is configured and
    the name does not resolve locally (common on locked-down servers) the proxy resolves it;
    internal names normally do resolve locally, so they are still caught here.
    """
    p = urlsplit(url)
    if p.scheme != "https" or not p.hostname:
        raise UnsafeURL("only https:// URLs are allowed")
    if p.username or p.password:
        raise UnsafeURL("URLs with embedded credentials are not allowed")
    host = p.hostname
    try:
        addrs = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addrs = {ipaddress.ip_address(ai[4][0].split("%")[0])
                     for ai in socket.getaddrinfo(host, p.port or 443, proto=socket.IPPROTO_TCP)}
        except socket.gaierror:
            if proxy_configured:
                return
            raise UnsafeURL(f"cannot resolve {host}") from None
    for a in addrs:
        if not a.is_global or a.is_multicast:
            raise UnsafeURL(f"{host} points to an internal or reserved address; only public feeds are allowed")
