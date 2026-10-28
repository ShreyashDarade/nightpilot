"""Ingest envelope validation: size caps and per-event checks (FR-003)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

MAX_BATCH_EVENTS = 500
MAX_EVENT_BYTES = 256 * 1024
MAX_REQUEST_BYTES = 8 * 1024 * 1024
MAX_IDEMPOTENCY_KEY_LEN = 128


@dataclass
class Rejection:
    index: int
    code: str
    message: str

    def as_dict(self) -> dict[str, Any]:
        return {"index": self.index, "code": self.code, "message": self.message}


class EnvelopeError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def validate_idempotency_key(key: str | None) -> str:
    if not key or not key.strip():
        raise EnvelopeError("VALIDATION_ERROR", "Idempotency-Key header is required")
    key = key.strip()
    if len(key) > MAX_IDEMPOTENCY_KEY_LEN or not key.isprintable():
        raise EnvelopeError("VALIDATION_ERROR", "Idempotency-Key is invalid")
    return key


def validate_batch(events: Any) -> None:
    if not isinstance(events, list):
        raise EnvelopeError("VALIDATION_ERROR", "events must be an array")
    if not events:
        raise EnvelopeError("VALIDATION_ERROR", "events must not be empty")
    if len(events) > MAX_BATCH_EVENTS:
        raise EnvelopeError("VALIDATION_ERROR", f"at most {MAX_BATCH_EVENTS} events per request")


def serialize_event(index: int, event: Any) -> tuple[bytes | None, Rejection | None]:
    """Canonical bytes for an event, or a rejection (non-object / oversized / unserializable)."""
    if not isinstance(event, dict):
        return None, Rejection(index, "NOT_AN_OBJECT", "event must be a JSON object")
    try:
        data = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError):
        return None, Rejection(index, "UNSERIALIZABLE", "event cannot be serialized as JSON")
    if len(data) > MAX_EVENT_BYTES:
        return None, Rejection(index, "EVENT_TOO_LARGE", f"event exceeds {MAX_EVENT_BYTES} bytes")
    return data, None
