"""Hash-chained, append-only audit events (FR-013).

Each tenant has its own chain: ``hash = sha256(prev_hash || canonical_json(record))``. Any edit,
deletion or reordering of a stored event breaks :func:`verify_chain`.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from .ids import iso_z

GENESIS_HASH = "0" * 64

HASHED_FIELDS = (
    "id",
    "tenant_id",
    "actor",
    "action",
    "resource",
    "result",
    "timestamp",
    "correlation_id",
    "source_ip",
    "details",
)


def _default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return iso_z(obj)
    return str(obj)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_default)


def compute_audit_hash(prev_hash: str | None, record: Mapping[str, Any]) -> str:
    body = {k: record.get(k) for k in HASHED_FIELDS}
    if isinstance(body["timestamp"], datetime):
        body["timestamp"] = iso_z(body["timestamp"])
    payload = (prev_hash or GENESIS_HASH) + canonical_json(body)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_chain(events: Iterable[Mapping[str, Any]]) -> tuple[bool, str | None]:
    """Verify an ordered (oldest first) list of one tenant's audit events.

    Returns ``(ok, first_bad_event_id)``.
    """
    prev = GENESIS_HASH
    for ev in events:
        if (ev.get("prev_hash") or GENESIS_HASH) != prev:
            return False, str(ev.get("id"))
        if compute_audit_hash(prev, ev) != ev.get("hash"):
            return False, str(ev.get("id"))
        prev = str(ev["hash"])
    return True, None
