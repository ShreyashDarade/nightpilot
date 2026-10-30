from __future__ import annotations

import os
import time
from collections.abc import Callable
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


def new_ids(prefix: str, n: int) -> list[str]:
    """``n`` ids that sort in the order they are returned: one timestamp and one random base for the whole call, then base + 0, + 1, ... (``new_id`` called ``n`` times
    within one millisecond gives ``n`` ids in a random order, so anything that reads rows back by id, in arrival order, would shuffle a fast request)."""
    ts = _b32(int(time.time() * 1000), 10)
    base = int.from_bytes(os.urandom(10), "big") >> 24  # 56 random bits: room for the counter below without wrapping the 80-bit field
    return [f"{prefix}_{ts}{_b32(base << 24 | i, 16)}" for i in range(n)]


def new_request_id() -> str:
    return new_id("req")


_clock_override: Callable[[], datetime] | None = None


def set_clock(fn: Callable[[], datetime] | None) -> None:
    """Simulated time for deterministic history seeding and tests. Refused in prod: audit/approval timestamps must be real."""
    global _clock_override
    if fn is not None and os.environ.get("TP_ENV", "dev") == "prod":
        raise RuntimeError("the simulated clock is not available in prod")
    _clock_override = fn


def utcnow() -> datetime:
    return _clock_override() if _clock_override is not None else datetime.now(UTC)


def iso_z(value: datetime) -> str:
    """UTC ISO-8601 with a trailing Z (API contract format)."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    value = value.astimezone(UTC)
    base = value.strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{value.microsecond:06d}Z" if value.microsecond else f"{base}Z"
