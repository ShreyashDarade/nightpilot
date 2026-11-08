"""The detectors' state store on the database: ``triagepilot.detectors.StateStore`` semantics (get / set / incr / append with TTL), bound to one (tenant, detector) and to the event time, backed by ``detector_state``.

One row per (tenant, detector, key); the value is stored as ``{"v": <json>}`` with an optional expiry. TTLs count from the EVENT time the store is bound to, so replays of old captures behave exactly
like live traffic and a key is gone when ``expires_at <= now``.

Reads go through an overlay that lives for one ingest transaction (``db.info``): a key is loaded once, every change happens in memory, and :func:`flush` writes the changed keys back (one UPDATE or INSERT
each) when the batch ends. That is safe because the tenant's ingest turn is serialised (an advisory lock every ingest path takes), so nobody else changes a tenant's state meanwhile.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from triagepilot.detectors.base import expiry_at, freeze, thaw, trim_drop
from triagepilot.detectors.common import STATE_KEY_MAX, bounded_key
from triagepilot_api.db.models import DetectorStateRow

if TYPE_CHECKING:
    from datetime import datetime

SWEEP_GRACE = timedelta(days=1)  # a row is swept only once its expiry (an EVENT-time instant) passed more than this long ago ...
SWEEP_AFTER = timedelta(days=14)  # ... AND nobody has written it for this long (wall clock): a replay of an old capture has expiries in the past but keeps writing its rows, so it is never swept mid-run
_OVERLAY = "tp_detector_state"
_swept_at: dict[str, Any] = {}


class _Entry:
    __slots__ = ("dirty", "exists", "expires_at", "value", "view")

    def __init__(self, value: Any, expires_at: Any, exists: bool) -> None:  # noqa: ANN401
        # ``value`` is the plain JSON ({"v": ...}) that is stored; ``view`` is its frozen, read-only counterpart handed to detectors (built on first read, then kept in step by append)
        self.value, self.expires_at, self.exists, self.dirty, self.view = value, expires_at, exists, False, None


class BoundState:
    """``StateStore`` for (tenant, detector) at event time ``now``. Cheap to create: it only holds references."""

    def __init__(self, db: Session, tenant_id: str, detector_id: str, now: datetime) -> None:
        self._db, self._tenant, self._detector, self._now = db, tenant_id, detector_id[:64], now
        self._cache: dict[tuple[str, str, str], _Entry] = db.info.setdefault(_OVERLAY, {})

    def _entry(self, key: str) -> _Entry:
        key = bounded_key(key, STATE_KEY_MAX)  # a key longer than the column is shortened to its head plus a digest of the WHOLE key, never cut (two keys that differ only in their tail stay two keys)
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
        e.value, e.expires_at, e.dirty, e.view = {"v": value}, expires_at, True, None

    @staticmethod
    def _view(e: _Entry) -> Any:  # noqa: ANN401
        if e.view is None:
            e.view = freeze(e.value.get("v"))
        return e.view

    def get(self, key: str) -> Any | None:  # noqa: ANN401
        e = self._entry(key)
        return self._view(e) if self._live(e) else None

    def set(self, key: str, value: Any, ttl_s: int | None = None) -> None:  # noqa: ANN401
        e = self._entry(key)
        self._put(e, thaw(value), self._expiry(ttl_s, e.expires_at if ttl_s is not None and self._live(e) else None))

    def incr(self, key: str, by: int = 1, ttl_s: int | None = None) -> int:
        e = self._entry(key)
        live = self._live(e)
        n = (e.value.get("v") if live else 0) or 0
        n = int(n) + by
        self._put(e, n, self._expiry(ttl_s, e.expires_at if live else None))
        return n

    def append(self, key: str, item: Any, max_len: int, ttl_s: int | None = None) -> Sequence[Any]:  # noqa: ANN401
        e = self._entry(key)
        live = self._live(e)
        items = list(e.value.get("v") or []) if live else []
        view = list(self._view(e) or ()) if live else []
        plain = thaw(item)
        items.append(plain)
        view.append(freeze(plain))
        drop = trim_drop(items, max_len)
        if drop:
            gone = set(drop)
            items = [x for i, x in enumerate(items) if i not in gone]
            view = [x for i, x in enumerate(view) if i not in gone]
        self._put(e, items, self._expiry(ttl_s, e.expires_at if live else None))
        e.view = out = tuple(view)
        return out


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
    """Delete this tenant's state rows that are expired (by ``SWEEP_GRACE``) AND untouched (for ``SWEEP_AFTER``); at most once an hour per tenant per process. A row with no expiry (a baseline such
    as a tool definition the drift detector trusts) is never deleted here: it is how a detector remembers, and it does not grow with traffic. A row whose expiry lies in the future (a repeat window of
    up to 30 days) is never deleted either, however long ago it was written. (Rows were once swept by how long ago they were last touched alone, which deleted such a baseline and let a poisoned
    definition pass as the first one the detector sees.)"""
    last = _swept_at.get(tenant_id)
    if last is not None and now - last < timedelta(hours=1):
        return 0
    _swept_at[tenant_id] = now
    res = db.execute(delete(DetectorStateRow).where(DetectorStateRow.tenant_id == tenant_id, DetectorStateRow.expires_at.is_not(None), DetectorStateRow.expires_at < now - SWEEP_GRACE,
                                                                  DetectorStateRow.updated_at < now - SWEEP_AFTER))
    return int(res.rowcount or 0)


def sweep_all(now: datetime | None = None) -> int:
    """The periodic caller (the leader's connector tick): sweep every active tenant whose last sweep by this process is over an hour old. Returns the rows deleted."""
    from triagepilot.telemetry import utcnow
    from triagepilot_api.db.base import system_session, tenant_session
    from triagepilot_api.db.models import TenantRow

    now = now or utcnow()
    with system_session() as sdb:
        tenants = [t for t in sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars() if _swept_at.get(t) is None or now - _swept_at[t] >= timedelta(hours=1)]
    deleted = 0
    for tid in tenants:
        with tenant_session(tid) as db:
            deleted += sweep(db, tid, now)
    return deleted
