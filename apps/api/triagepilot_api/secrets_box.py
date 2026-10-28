"""Per-tenant encryption of provider API keys (bring-your-own-key).

Scheme: Fernet (AES-128-CBC + HMAC-SHA256, authenticated) with a key derived per tenant from the master key
``TP_SECRETS_KEY`` via HKDF-SHA256 (``info`` binds the tenant). A ciphertext written for one tenant therefore fails to
authenticate under any other tenant's derived key, even if the rows are copied across. Only ciphertext and the last 4
characters are stored. Plaintext exists only inside :func:`decrypt` callers, for the duration of one provider call.

The master key is never generated in prod. In dev/test a missing key yields a random per-process key (stored keys do not
survive a restart, which is safe, and ``scripts/dev.py`` writes a persistent one into the git-ignored ``.env``).
"""

from __future__ import annotations

import base64
import secrets

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import Settings, get_settings
from .errors import ApiError

_INFO_PREFIX = b"triagepilot/provider-key/v1/"
_generated: str | None = None


class SecretsUnavailable(Exception):
    """Raised (never with key material) when a stored secret cannot be decrypted."""


def _master(settings: Settings | None = None) -> bytes:
    global _generated
    s = settings or get_settings()
    raw = s.secrets_key
    if not raw:
        if s.env == "prod":
            raise ApiError("INTERNAL_ERROR", "TP_SECRETS_KEY is not configured; provider keys cannot be stored", status=503)
        if _generated is None:
            _generated = secrets.token_urlsafe(48)
        raw = _generated
    return raw.encode()


def _fernet(tenant_id: str, settings: Settings | None = None) -> Fernet:
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO_PREFIX + tenant_id.encode()).derive(_master(settings))
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt(tenant_id: str, provider: str, plaintext: str, settings: Settings | None = None) -> str:
    """Ciphertext bound to the tenant (derived key) and, through the payload prefix, to the provider."""
    return _fernet(tenant_id, settings).encrypt(f"{provider}\x00{plaintext}".encode()).decode()


def decrypt(tenant_id: str, provider: str, token: str, settings: Settings | None = None) -> str:
    try:
        text = _fernet(tenant_id, settings).decrypt(token.encode()).decode()
    except InvalidToken:
        raise SecretsUnavailable("stored key cannot be decrypted (master key changed or ciphertext not for this tenant)") from None
    owner, _, key = text.partition("\x00")
    if owner != provider:
        raise SecretsUnavailable("stored key belongs to a different provider")
    return key


def last4(secret: str) -> str:
    return secret[-4:] if len(secret) >= 8 else "****"  # never reveal most of a short secret
