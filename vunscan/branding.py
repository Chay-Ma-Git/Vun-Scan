"""Build credit, kept out of the templates as plain text.

The credit is stored obfuscated (XOR + base64) so it does not show up when someone
searches the source or the templates for the brand name, and is decoded once at
startup into the ``built_by`` template global. This is a deterrent against casual
removal, not security: anyone who can read this file can still recover and change it,
and the decoded text is shown in the page like any other label.
"""
from __future__ import annotations

import base64

_K = b"vs-mark"
_B = "NAZEARVSCQ9TewQGGwcXHVleV0I="


def built_by() -> str:
    raw = base64.b64decode(_B)
    return bytes(b ^ _K[i % len(_K)] for i, b in enumerate(raw)).decode()
