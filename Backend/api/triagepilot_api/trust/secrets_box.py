"""Per-tenant encryption of secrets (provider API keys, connector/sink/notification credentials), KMS-ready and rotatable.

Layers:
* **Key provider** (``KeyProvider``): where master key material comes from. ``env`` (``TP_SECRETS_KEY`` + ``TP_SECRETS_KEY_PREVIOUS`` for
  rotation), ``file`` (``TP_SECRETS_KEY_FILE``: a mounted Docker/Kubernetes secret, re-read on change), or ``kms`` (an adapter class named by
  ``TP_KMS_ADAPTER=module:Class`` implementing :class:`Kms`: data keys are generated and wrapped by the KMS, only wrapped keys are stored).
* **Per-tenant key**: Fernet (AES-128-CBC + HMAC-SHA256, authenticated) keyed by HKDF-SHA256(master, info=tenant). A ciphertext copied to another
  tenant (or bound to another purpose) fails to authenticate.
* **Versioned ciphertext**: ``v2.<key id>.<fernet token>``. Decryption picks the key by id, so old and new keys coexist during rotation
  (``rotate-secrets-key`` re-encrypts everything under the current key). Pre-v2 ciphertexts (bare Fernet tokens) still decrypt with any known key.

Plaintext exists only in the caller that decrypts, for the duration of one use. Nothing here logs a secret, a key or a token.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import secrets
import threading
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Protocol

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.core.errors import ApiError

_INFO_PREFIX = b"triagepilot/provider-key/v1/"
PREFIX = "v2"


class SecretsUnavailable(Exception):
    """A stored secret cannot be decrypted (unknown key id, wrong tenant/purpose, or tampering). Never carries key material."""


class KeyProvider(Protocol):
    def current(self) -> tuple[str, bytes]: ...
    def get(self, key_id: str) -> bytes | None: ...
    def all_ids(self) -> list[str]: ...


def key_id_of(master: bytes) -> str:
    return "k" + hashlib.sha256(master).hexdigest()[:8]


# ------------------------------------------------------------------ providers


class EnvKeyProvider:
    """``TP_SECRETS_KEY`` (current) + ``TP_SECRETS_KEY_PREVIOUS`` (comma separated, still accepted for decryption)."""

    def __init__(self, settings: Settings):
        self.s = settings

    def _keys(self) -> list[bytes]:
        raw = self.s.secrets_key
        keys = [raw.encode()] if raw else []
        keys += [k.strip().encode() for k in (self.s.secrets_key_previous or "").split(",") if k.strip()]
        return keys

    def current(self) -> tuple[str, bytes]:
        keys = self._keys()
        if not keys:
            raise ApiError("INTERNAL_ERROR", "TP_SECRETS_KEY is not configured; secrets cannot be stored", status=503)
        return key_id_of(keys[0]), keys[0]

    def get(self, key_id: str) -> bytes | None:
        return next((k for k in self._keys() if key_id_of(k) == key_id), None)

    def all_ids(self) -> list[str]:
        return [key_id_of(k) for k in self._keys()]


class FileKeyProvider(EnvKeyProvider):
    """The current key is the first line of ``TP_SECRETS_KEY_FILE`` (re-read on every use, so a mounted secret can be rotated in place);
    further lines are previous keys."""

    def _keys(self) -> list[bytes]:
        path = self.s.secrets_key_file
        if not path:
            return super()._keys()
        lines = [ln.strip() for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")]
        return [ln.encode() for ln in lines]


class Kms(ABC):
    """A key-management service adapter. ``generate_data_key`` returns (plaintext, wrapped); only ``wrapped`` is ever stored."""

    @abstractmethod
    def generate_data_key(self) -> tuple[bytes, bytes]: ...

    @abstractmethod
    def unwrap(self, wrapped: bytes) -> bytes: ...


class KmsKeyProvider:
    """Envelope encryption through a :class:`Kms`. Wrapped data keys live in the ``secret_keys`` table; the newest active one is current.
    The plaintext data key is cached in memory only."""

    def __init__(self, kms: Kms):
        self.kms = kms
        self._cache: dict[str, bytes] = {}
        self._lock = threading.Lock()

    def _db(self):  # noqa: ANN202
        from triagepilot_api.db.base import system_session

        return system_session()

    def current(self) -> tuple[str, bytes]:
        from sqlalchemy import select

        from triagepilot.telemetry import utcnow
        from triagepilot_api.db.models import SecretKeyRow

        with self._db() as db:
            row = db.execute(select(SecretKeyRow).where(SecretKeyRow.retired_at.is_(None)).order_by(SecretKeyRow.created_at.desc())).scalars().first()
            if row is None:
                plain, wrapped = self.kms.generate_data_key()
                kid = key_id_of(plain)
                db.add(SecretKeyRow(kid=kid, wrapped=base64.b64encode(wrapped).decode(), created_at=utcnow()))
                db.flush()
                with self._lock:
                    self._cache[kid] = plain
                return kid, plain
            kid, wrapped_b64 = row.kid, row.wrapped
        return kid, self._plain(kid, wrapped_b64)

    def _plain(self, kid: str, wrapped_b64: str) -> bytes:
        with self._lock:
            if kid in self._cache:
                return self._cache[kid]
        plain = self.kms.unwrap(base64.b64decode(wrapped_b64))
        with self._lock:
            self._cache[kid] = plain
        return plain

    def get(self, key_id: str) -> bytes | None:
        from sqlalchemy import select

        from triagepilot_api.db.models import SecretKeyRow

        with self._db() as db:
            row = db.execute(select(SecretKeyRow).where(SecretKeyRow.kid == key_id)).scalar_one_or_none()
            wrapped = row.wrapped if row else None
        return self._plain(key_id, wrapped) if wrapped else None

    def all_ids(self) -> list[str]:
        from sqlalchemy import select

        from triagepilot_api.db.models import SecretKeyRow

        with self._db() as db:
            return list(db.execute(select(SecretKeyRow.kid)).scalars())

    def rotate(self) -> str:
        """Create a new data key and make it current (the previous one stays for decryption until the data is re-encrypted)."""
        from sqlalchemy import select

        from triagepilot.telemetry import utcnow
        from triagepilot_api.db.models import SecretKeyRow

        plain, wrapped = self.kms.generate_data_key()
        kid = key_id_of(plain)
        with self._db() as db:
            for row in db.execute(select(SecretKeyRow).where(SecretKeyRow.retired_at.is_(None))).scalars():
                row.retired_at = utcnow()
            db.add(SecretKeyRow(kid=kid, wrapped=base64.b64encode(wrapped).decode(), created_at=utcnow()))
        with self._lock:
            self._cache[kid] = plain
        return kid


_provider_override: KeyProvider | None = None


def set_provider(provider: KeyProvider | None) -> None:
    """Tests and embedding deployments install a provider explicitly (None restores the configured one)."""
    global _provider_override
    _provider_override = provider


_generated: bytes | None = None


class _DevProvider(EnvKeyProvider):
    """dev/test only: a random per-process key when TP_SECRETS_KEY is unset (stored secrets do not survive a restart: safe)."""

    def _keys(self) -> list[bytes]:
        global _generated
        keys = super()._keys()
        if keys:
            return keys
        if _generated is None:
            _generated = secrets.token_urlsafe(48).encode()
        return [_generated]


def provider(settings: Settings | None = None) -> KeyProvider:
    if _provider_override is not None:
        return _provider_override
    s = settings or get_settings()
    kind = s.secrets_provider
    if kind == "kms":
        if not s.kms_adapter or ":" not in s.kms_adapter:
            raise ApiError("INTERNAL_ERROR", "TP_SECRETS_PROVIDER=kms needs TP_KMS_ADAPTER=module:Class", status=503)
        mod, _, cls = s.kms_adapter.partition(":")
        return KmsKeyProvider(getattr(importlib.import_module(mod), cls)())
    if kind == "file":
        return FileKeyProvider(s)
    if s.env == "prod":
        return EnvKeyProvider(s)
    return _DevProvider(s)


# ------------------------------------------------------------------ encrypt / decrypt


def _fernet(master: bytes, tenant_id: str) -> Fernet:
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO_PREFIX + tenant_id.encode()).derive(master)
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt(tenant_id: str, binding: str, plaintext: str, settings: Settings | None = None) -> str:
    """``binding`` ties the ciphertext to its purpose (a provider id, a secret ref): it cannot be replayed under another one."""
    kid, master = provider(settings).current()
    token = _fernet(master, tenant_id).encrypt(f"{binding}\x00{plaintext}".encode()).decode()
    return f"{PREFIX}.{kid}.{token}"


def key_id_of_ciphertext(ciphertext: str) -> str | None:
    parts = ciphertext.split(".", 2)
    return parts[1] if len(parts) == 3 and parts[0] == PREFIX else None


def decrypt(tenant_id: str, binding: str, ciphertext: str, settings: Settings | None = None) -> str:
    prov = provider(settings)
    kid = key_id_of_ciphertext(ciphertext)
    candidates: list[bytes] = []
    if kid is not None:
        master = prov.get(kid)
        if master is None:
            raise SecretsUnavailable("stored secret was encrypted with a key that is not available (rotated out?)")
        candidates, token = [master], ciphertext.split(".", 2)[2]
    else:  # a pre-v2 ciphertext: bare Fernet token, key id not recorded: try every known key
        token = ciphertext
        candidates = [m for i in prov.all_ids() if (m := prov.get(i)) is not None]
    for master in candidates:
        try:
            text = _fernet(master, tenant_id).decrypt(token.encode()).decode()
        except InvalidToken:
            continue
        owner, _, secret = text.partition("\x00")
        if owner != binding:
            raise SecretsUnavailable("stored secret belongs to a different purpose")
        return secret
    raise SecretsUnavailable("stored secret cannot be decrypted (master key changed or ciphertext not for this tenant)")


def last4(secret: str) -> str:
    return secret[-4:] if len(secret) >= 8 else "****"  # never reveal most of a short secret
