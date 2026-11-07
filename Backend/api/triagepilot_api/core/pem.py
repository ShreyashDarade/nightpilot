"""PEM certificates in connector settings (``ca_pem``): the public certificate (or CA chain) a connector trusts for a manager with a private or self-signed certificate.

Validated when the connector is saved (a real X.509 certificate, not expired, nothing else in the text, above all no private key) and never shown back: a listing carries a one-line
summary (SHA-256 fingerprint of the first certificate and its expiry) so an administrator can recognise it. Hostname verification stays on whatever is trusted here.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import serialization

MAX_PEM_BYTES = 16 * 1024
MAX_CERTIFICATES = 5
_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.S)
SUMMARY_PREFIX = "certificate sha256:"


class PemError(ValueError):
    """The text is not a usable certificate bundle. The message is safe to return: it never contains the text."""


def certificates(pem: str) -> list[x509.Certificate]:
    text = pem.strip()
    if not text:
        raise PemError("the certificate is empty")
    if len(text.encode("utf-8")) > MAX_PEM_BYTES:
        raise PemError(f"the certificate text is larger than {MAX_PEM_BYTES // 1024} KB")
    blocks = _BLOCK.findall(text)
    if any("PRIVATE KEY" in kind for kind in blocks) or "PRIVATE KEY" in text:
        raise PemError("a private key must never be pasted here: send only the public certificate")
    if not blocks or any(kind != "CERTIFICATE" for kind in blocks):
        raise PemError("only PEM CERTIFICATE blocks are accepted")
    rest = _BLOCK.sub("", text).strip()
    if rest:
        raise PemError("the text holds something other than certificates")
    found = []
    for match in _BLOCK.finditer(text):
        try:
            found.append(x509.load_pem_x509_certificate(match.group(0).encode("ascii")))
        except (ValueError, UnicodeEncodeError) as exc:
            raise PemError("a certificate block cannot be parsed") from exc
    if len(found) > MAX_CERTIFICATES:
        raise PemError(f"at most {MAX_CERTIFICATES} certificates")
    return found


def validate(pem: str) -> str:
    """The text, stripped, when it is a bundle of unexpired certificates; PemError otherwise."""
    certs = certificates(pem)
    now = datetime.now(UTC)
    for cert in certs:
        if cert.not_valid_after_utc <= now:
            raise PemError("a certificate in the bundle has expired")
        if cert.not_valid_before_utc > now:
            raise PemError("a certificate in the bundle is not valid yet")
    return pem.strip()


def summary(pem: str) -> str:
    """One line that identifies the bundle without revealing it: fingerprint of the first certificate and its expiry (or a marker when it cannot be read)."""
    try:
        first = certificates(pem)[0]
    except PemError:
        return "certificate (unreadable)"
    digest = hashlib.sha256(first.public_bytes(serialization.Encoding.DER)).hexdigest()
    return f"{SUMMARY_PREFIX}{digest[:32]} expires {first.not_valid_after_utc.date().isoformat()}"
