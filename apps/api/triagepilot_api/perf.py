"""Latency support: per-request DB timing (Server-Timing) and a per-tenant read cache with write-based invalidation.

Cache correctness rule: an entry records the version of every table it depends on, per tenant. Any committed write that
touches one of those tables for that tenant bumps its version, so the next read recomputes. The TTL only bounds
time-dependent output ("now"-relative windows). Tenants never share an entry (the tenant id is part of the key).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from contextvars import ContextVar
from typing import Any, TypeVar

from sqlalchemy import Engine, event

T = TypeVar("T")

# ---------------------------------------------------------------- Server-Timing

_timing: ContextVar[dict[str, float] | None] = ContextVar("tp_timing", default=None)


def start_request() -> dict[str, float]:
    t: dict[str, float] = {"db_ms": 0.0, "queries": 0.0}
    _timing.set(t)
    return t


def server_timing(t: dict[str, float], total_ms: float) -> str:
    db = t["db_ms"]
    return f"db;dur={db:.1f}, app;dur={max(total_ms - db, 0.0):.1f}, total;dur={total_ms:.1f}"


def install_engine_timing(engine: Engine) -> None:
    """Accumulate time spent in the database driver into the current request's timing dict (no-op outside a request)."""

    @event.listens_for(engine, "before_cursor_execute")
    def _before(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001, ARG001
        conn.info["tp_q0"] = time.perf_counter()

    @event.listens_for(engine, "after_cursor_execute")
    def _after(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001, ARG001
        t = _timing.get()
        q0 = conn.info.pop("tp_q0", None)
        if t is not None and q0 is not None:
            t["db_ms"] += (time.perf_counter() - q0) * 1000
            t["queries"] += 1


# ---------------------------------------------------------------- per-tenant table versions

_versions: dict[tuple[str, str], int] = {}
_vlock = threading.Lock()


def bump(tenant_id: str, tables: set[str]) -> None:
    with _vlock:
        for t in tables:
            _versions[(tenant_id, t)] = _versions.get((tenant_id, t), 0) + 1


def versions(tenant_id: str, tables: tuple[str, ...]) -> tuple[int, ...]:
    with _vlock:
        return tuple(_versions.get((tenant_id, t), 0) for t in tables)


def purge_tenant(tenant_id: str) -> int:
    """Drop every cached read of this tenant (a retention run removed data the cached answers were computed from). Returns how many entries went."""
    with _vlock:
        gone = [k for k in _cache if k[0] == tenant_id]
        for k in gone:
            _cache.pop(k, None)
        for k in [k for k in _versions if k[0] == tenant_id]:
            _versions[k] = _versions[k] + 1  # an answer computed before this moment can never be served again
        return len(gone)


def invalidate_all() -> None:
    """Seeds and tests that write with raw statements call this; normal writes are tracked automatically."""
    with _vlock:
        _versions.clear()
        _cache.clear()


def install_write_tracking(factory: Any) -> None:  # noqa: ANN401 - a sessionmaker
    """Record which (tenant, table) pairs a session wrote, and bump their versions only once the commit succeeded."""

    @event.listens_for(factory, "after_flush")
    def _flush(session, flush_context):  # noqa: ANN001, ARG001
        touched: set[tuple[str, str]] = session.info.setdefault("tp_touched", set())
        for obj in (*session.new, *session.dirty, *session.deleted):
            tid = getattr(obj, "tenant_id", None) or session.info.get("tenant_id")
            table = getattr(obj, "__tablename__", None)
            if tid and table:
                touched.add((tid, table))

    @event.listens_for(factory, "after_commit")
    def _commit(session):  # noqa: ANN001
        touched = session.info.pop("tp_touched", None)
        if touched:
            by_tenant: dict[str, set[str]] = {}
            for tid, table in touched:
                by_tenant.setdefault(tid, set()).add(table)
            for tid, tables in by_tenant.items():
                bump(tid, tables)

    @event.listens_for(factory, "after_rollback")
    def _rollback(session):  # noqa: ANN001
        session.info.pop("tp_touched", None)


# ---------------------------------------------------------------- the cache

_cache: dict[tuple[str, str], tuple[float, tuple[int, ...], Any]] = {}
_MAX_ENTRIES = 2000


def cached(tenant_id: str, key: str, deps: tuple[str, ...], ttl_s: float, compute: Callable[[], T]) -> T:
    """Return a fresh-enough cached value or compute it. Versions are read BEFORE computing, so a write that lands mid-compute
    makes the stored entry stale-on-arrival and the next call recomputes (never serves data older than the last commit)."""
    k = (tenant_id, key)
    now = time.monotonic()
    ver = versions(tenant_id, deps)
    hit = _cache.get(k)
    if hit is not None and hit[0] > now and hit[1] == ver:
        return hit[2]  # type: ignore[no-any-return]
    value = compute()
    if len(_cache) >= _MAX_ENTRIES:
        for old in sorted(_cache, key=lambda x: _cache[x][0])[: _MAX_ENTRIES // 4]:
            _cache.pop(old, None)
    _cache[k] = (now + ttl_s, ver, value)
    return value
