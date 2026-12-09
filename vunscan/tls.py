"""HTTPS certificate files for uvicorn.

Accepts what Windows gives you: a .pfx / .p12 exported from the certificate store (with its
password), or PEM files (certificate + private key). A .pfx is converted to PEM in a temporary
folder that the caller deletes as soon as the server has loaded it.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from pathlib import Path


class TLSError(ValueError):
    pass


def files(cert: str, key: str, password: str, tmp: str) -> dict:
    """uvicorn keyword arguments: ssl_certfile / ssl_keyfile (/ ssl_keyfile_password)."""
    cert_path = Path(cert)
    if not cert_path.is_file():
        raise TLSError(f"{cert} not found")
    if cert_path.suffix.lower() in (".pfx", ".p12"):
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.serialization import pkcs12
        except ImportError as e:  # pragma: no cover - it is in requirements.txt
            raise TLSError("reading a .pfx needs the 'cryptography' package (pip install -r requirements.txt)") from e
        try:
            pkey, leaf, chain = pkcs12.load_key_and_certificates(cert_path.read_bytes(),
                                                                 password.encode() if password else None)
        except ValueError as e:
            raise TLSError(f"could not open {cert}: wrong tls_password, or not a PKCS#12 file ({e})") from e
        if pkey is None or leaf is None:
            raise TLSError(f"{cert} has no private key: export it again with 'Yes, export the private key'")
        out_cert, out_key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
        pem = serialization.Encoding.PEM
        out_cert.write_bytes(b"".join(c.public_bytes(pem) for c in [leaf, *(chain or [])]))
        # The key never touches the disk unencrypted: it is sealed with a one-time password kept in memory.
        once = secrets.token_urlsafe(32)
        out_key.write_bytes(pkey.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                               serialization.BestAvailableEncryption(once.encode())))
        return {"ssl_certfile": str(out_cert), "ssl_keyfile": str(out_key), "ssl_keyfile_password": once}
    if not key:
        raise TLSError("a PEM certificate needs tls_key (the private key file) as well")
    if not Path(key).is_file():
        raise TLSError(f"{key} not found")
    out = {"ssl_certfile": str(cert_path), "ssl_keyfile": key}
    if password:
        out["ssl_keyfile_password"] = password
    return out


def expires(cert: str, password: str = "") -> datetime | None:
    """When the server certificate stops being valid (UTC), or None if it cannot be read."""
    try:
        from cryptography import x509
        data = Path(cert).read_bytes()
        if Path(cert).suffix.lower() in (".pfx", ".p12"):
            from cryptography.hazmat.primitives.serialization import pkcs12
            leaf = pkcs12.load_key_and_certificates(data, password.encode() if password else None)[1]
        else:
            leaf = x509.load_pem_x509_certificate(data)
        return leaf.not_valid_after_utc if leaf else None
    except Exception:  # noqa: BLE001 - informational only
        return None


def days_left(cert: str, password: str = "") -> int | None:
    until = expires(cert, password)
    return None if until is None else (until - datetime.now(timezone.utc)).days
