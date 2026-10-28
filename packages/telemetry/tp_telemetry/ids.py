from __future__ import annotations

import os
import time
from datetime import UTC, datetime

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # Crockford base32


def _b32(value: int, length: int) -> str:
    out = []
    for _ in range(length):
        out.append(_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(out))


def new_id(prefix: str) -> str:
    """Unique, roughly time-sortable id: ``<prefix>_<10 char ms timestamp><16 char random>``."""
    ts = _b32(int(time.time() * 1000), 10)
    rand = _b32(int.from_bytes(os.urandom(10), "big"), 16)
    return f"{prefix}_{ts}{rand}"


def new_request_id() -> str:
    return new_id("req")


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso_z(value: datetime) -> str:
    """UTC ISO-8601 with a trailing Z (API contract format)."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    value = value.astimezone(UTC)
    base = value.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{value.microsecond:06d}Z" if value.microsecond else f"{base}Z"
