"""The detectors' state store on the database: ``tp_detectors.StateStore`` semantics (get / set / incr / append with TTL), bound to one (tenant, detector) and to the event time, backed by ``detector_state``.

One row per (tenant, detector, key); the value is stored as ``{"v": <json>}`` with an optional expiry. TTLs count from the EVENT time the store is bound to, so replays of old captures behave exactly
like live traffic and a key is gone when ``expires_at <= now``.

Reads go through an overlay that lives for one ingest transaction (``db.info``): a key is loaded once, every change happens in memory, and :func:`flush` writes the changed keys back (one UPDATE or INSERT
each) when the batch ends. That is safe because the tenant's ingest turn is serialised (an advisory lock every ingest path takes), so nobody else changes a tenant's state meanwhile.
"""

from __future__ import annotations

import copy
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from tp_detectors.base import expiry_at, trim_oldest

from triagepilot_api.db.models import DetectorStateRow

if TYPE_CHECKING:
    from datetime import datetime

SWEEP_AFTER = timedelta(days=14)  # a state row nobody has touched for this long (wall clock) is dead for live traffic and for any replay still in progress
_OVERLAY = "tp_detector_state"
_swept_at: dict[str, Any] = {}


class _Entry:
    __slots__ = ("dirty", "exists", "expires_at", "value")

    def __init__(self, value: Any, expires_at: Any, exists: bool) -> None:  # noqa: ANN401
        self.value, self.expires_at, self.exists, self.dirty = value, expires_at, exists, False


class BoundState:
    """``StateStore`` for (tenant, detector) at event time ``now``. Cheap to create: it only holds references."""

    def __init__(self, db: Session, tenant_id: str, detector_id: str, now: datetime) -> None:
        self._db, self._tenant, self._detector, self._now = db, tenant_id, detector_id[:64], now
        self._cache: dict[tuple[str, str, str], _Entry] = db.info.setdefault(_OVERLAY, {})

    def _entry(self, key: str) -> _Entry:
        key = key[:200]
        k = (self._tenant, self._detector, key)
        e = self._cache.get(k)
        if e is None:
            row = self._db.execute(select(DetectorStateRow).where(DetectorStateRow.tenant_id == self._tenant, DetectorStateRow.detector_id == self._detector,
                                                                  DetectorStateRow.key == key)).scalar_one_or_none()
            e = _Entry(row.value if row is not None else None, row.expires_at if row is not None else None, row is not None)
            self._cache[k] = e
        return e

    def _live(self, e: _Entry) -> bool:
        return e.value is not None and not (e.expires_at is not None and e.expires_at <= self._now)

    def _expiry(self, ttl_s: int | None, old: Any = None) -> Any:  # noqa: ANN401
        return expiry_at(self._now, ttl_s, old)

    @staticmethod
    def _put(e: _Entry, value: Any, expires_at: Any) -> None:  # noqa: ANN401
        e.value, e.expires_at, e.dirty = {"v": value}, expires_at, True

    def get(self, key: str) -> Any | None:  # noqa: ANN401
        e = self._entry(key)
        return copy.deepcopy(e.value.get("v")) if self._live(e) else None

    def set(self, key: str, value: Any, ttl_s: int | None = None) -> None:  # noqa: ANN401
        e = self._entry(key)
        self._put(e, copy.deepcopy(value), self._expiry(ttl_s, e.expires_at if ttl_s is not None and self._live(e) else None))

    def incr(self, key: str, by: int = 1, ttl_s: int | None = None) -> int:
        e = self._entry(key)
        live = self._live(e)
        n = (e.value.get("v") if live else 0) or 0
        n = int(n) + by
        self._put(e, n, self._expiry(ttl_s, e.expires_at if live else None))
        return n

    def append(self, key: str, item: Any, max_len: int, ttl_s: int | None = None) -> list[Any]:  # noqa: ANN401
        e = self._entry(key)
        live = self._live(e)
        items = list(e.value.get("v") or []) if live else []
        items.append(copy.deepcopy(item))
        items = trim_oldest(items, max_len)
        self._put(e, items, self._expiry(ttl_s, e.expires_at if live else None))
        return copy.deepcopy(items)


def bind(db: Session, tenant_id: str, detector_id: str, now: datetime) -> BoundState:
    return BoundState(db, tenant_id, detector_id, now)


def flush(db: Session, now: datetime) -> int:
    """Write the changed keys of this transaction back (one row each) and drop the overlay. Returns how many keys were written."""
    cache: dict[tuple[str, str, str], _Entry] = db.info.pop(_OVERLAY, {})
    written = 0
    for (tenant_id, detector_id, key), e in cache.items():
        if not e.dirty or e.value is None:
            continue
        row = db.get(DetectorStateRow, (tenant_id, detector_id, key)) if e.exists else None
        if row is not None:
            row.value, row.expires_at, row.updated_at = e.value, e.expires_at, now
        else:
            db.add(DetectorStateRow(tenant_id=tenant_id, detector_id=detector_id, key=key, value=e.value, expires_at=e.expires_at, updated_at=now))
        written += 1
    if written:
        db.flush()  # pending rows must be visible to the next read of this transaction: a nested ingest (a decoy's own event) flushes the overlay mid-request and the outer step then reads the same keys
    return written


def forget_tenant(db: Session, tenant_id: str) -> None:
    db.execute(delete(DetectorStateRow).where(DetectorStateRow.tenant_id == tenant_id))
    for k in [k for k in db.info.get(_OVERLAY, {}) if k[0] == tenant_id]:
        del db.info[_OVERLAY][k]


def sweep(db: Session, tenant_id: str, now: datetime) -> int:
    """Delete this tenant's state rows nobody has touched for ``SWEEP_AFTER`` of wall-clock time; at most once an hour per tenant per process."""
    last = _swept_at.get(tenant_id)
    if last is not None and now - last < timedelta(hours=1):
        return 0
    _swept_at[tenant_id] = now
    res = db.execute(delete(DetectorStateRow).where(DetectorStateRow.tenant_id == tenant_id, DetectorStateRow.updated_at < now - SWEEP_AFTER))
    return int(res.rowcount or 0)
