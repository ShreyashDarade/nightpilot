"""Append-only, per-tenant hash-chained audit log (FR-013).

A request only INSERTS its audit events (and a ``audit_pending`` marker per event) in its own transaction: no lock, no read of the chain head, nothing that another request of the
same tenant can wait for (gate r8: the per-tenant head lock was held through COMMIT and every audited transaction of a tenant queued behind it, 0.8 s a statement). The events are
linked into the hash chain (``audit_chain``: position, ``prev_hash``, ``hash``) by ONE chainer at a time, the holder of the ``audit-chainer`` lease, every
``audit_chain_interval_s`` (1 s), a batch per tenant per transaction. ``audit_events`` itself stays strictly append-only; the chain is a second append-only table.

What that changes, stated plainly: an event is hash-covered about a second after it commits, not at its own commit. In that window it is already append-only for the application role
(RLS, trigger, no UPDATE/DELETE grant), but a database OWNER could alter it without breaking any hash. A database owner can drop the triggers at any time anyway: the chain plus the
external sink (which ships chained events only) is the control that detects that, and ``tp_audit_chain_lag_seconds`` / the TPAuditChain* alerts watch the window.

The chain order is the chainer's order (``pos``), not ``seq``: a transaction that commits late can hold a lower ``seq`` than an event chained before it. ``seq`` stays the event's
identity; verification, export and the sink work by ``pos``.

``audit_chain_mode = inline`` (tests, single-process dev) links the transaction's own events inside the same transaction under the head lock, i.e. the previous behaviour.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime
from typing import Any

from sqlalchemy import Select, delete, event, exists, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from triagepilot.telemetry import GENESIS_HASH, compute_audit_hash, new_id, redact, utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import AuditChainRow, AuditEventRow, AuditHeadRow, AuditPendingRow, TenantRow

log = logging.getLogger("triagepilot.audit")

_DELETE_CHUNK = 500


def record(
    db: Session,
    *,
    tenant_id: str,
    actor: str,
    action: str,
    resource: str,
    correlation_id: str,
    result: str = "success",
    source_ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Queue an audit event on ``db``'s transaction. It is inserted (and marked pending for the chainer) just before COMMIT, together with the mutation; nothing is locked."""
    db.info.setdefault("tp_audit", []).append({
        "id": new_id("aud"),
        "tenant_id": tenant_id,
        "actor": actor,
        "action": action,
        "resource": resource,
        "result": result,
        "timestamp": utcnow(),
        "correlation_id": correlation_id,
        "source_ip": source_ip,
        "details": redact(details or {}),
    })


def hashed_fields(r: AuditEventRow) -> dict[str, Any]:
    return {"id": r.id, "tenant_id": r.tenant_id, "actor": r.actor, "action": r.action, "resource": r.resource, "result": r.result, "timestamp": r.timestamp,
            "correlation_id": r.correlation_id, "source_ip": r.source_ip, "details": r.details}


def _lock_head(session: Session, tenant_id: str) -> AuditHeadRow:
    stmt = select(AuditHeadRow).where(AuditHeadRow.tenant_id == tenant_id).with_for_update()
    head = session.execute(stmt).scalar_one_or_none()
    if head is None:  # first event of a tenant: create the head without racing another transaction doing the same
        dialect = session.get_bind().dialect.name
        insert = pg_insert if dialect == "postgresql" else sqlite_insert
        session.execute(insert(AuditHeadRow).values(tenant_id=tenant_id, last_hash=GENESIS_HASH, count=0).on_conflict_do_nothing())
        head = session.execute(stmt).scalar_one()
    return head


def link_pending(session: Session, tenant_id: str, limit: int | None = None) -> int:
    """Link up to ``limit`` of the tenant's pending events into its chain, in seq order, under the head lock (the caller commits). The head is locked BEFORE the pending events are
    read, so a second linker (a misconfigured inline process next to the chainer) waits, then sees the first one's deletions and links only what is left. Returns the events linked."""
    limit = limit or max(1, get_settings().audit_chain_batch)
    head = _lock_head(session, tenant_id)
    # the application role can INSERT into audit_pending, so a marker for an event that is ALREADY chained (a replayed or forged one) must not wedge the chainer: it is dropped, never linked twice
    stale = list(session.execute(select(AuditPendingRow.event_id).where(AuditPendingRow.tenant_id == tenant_id, exists().where(AuditChainRow.event_id == AuditPendingRow.event_id))).scalars())
    if stale:
        from triagepilot_api.core import metrics

        for i in range(0, len(stale), _DELETE_CHUNK):
            session.execute(delete(AuditPendingRow).where(AuditPendingRow.tenant_id == tenant_id, AuditPendingRow.event_id.in_(stale[i:i + _DELETE_CHUNK])))
        metrics.AUDIT_CHAIN_STALE_MARKERS.inc(len(stale))  # a forensic signal: the chainer never produces such a marker itself
        log.warning("audit chain: dropped %d pending marker(s) of events that are already chained in tenant %s (event ids: %s)", len(stale), tenant_id, ", ".join(stale[:5]))
    rows = list(session.execute(select(AuditEventRow).join(AuditPendingRow, AuditPendingRow.event_id == AuditEventRow.id)
                                .where(AuditPendingRow.tenant_id == tenant_id, AuditEventRow.tenant_id == tenant_id,
                                       ~exists().where(AuditChainRow.event_id == AuditEventRow.id)).order_by(AuditEventRow.seq).limit(limit)).scalars())
    if not rows:
        return 0
    prev, pos = head.last_hash, head.count or 0
    for r in rows:
        pos += 1
        digest = compute_audit_hash(prev, hashed_fields(r))
        session.add(AuditChainRow(tenant_id=tenant_id, pos=pos, event_id=r.id, prev_hash=prev, hash=digest))
        prev = digest
    ids = [r.id for r in rows]
    for i in range(0, len(ids), _DELETE_CHUNK):
        session.execute(delete(AuditPendingRow).where(AuditPendingRow.tenant_id == tenant_id, AuditPendingRow.event_id.in_(ids[i:i + _DELETE_CHUNK])))
    head.last_hash, head.count = prev, pos
    session.flush()
    return len(rows)


def chain_pending(session: Session) -> int:
    """The ``before_commit`` hook: insert this transaction's queued events and their pending markers. ``inline`` mode then links them (and any other pending event of the tenant)
    right here under the head lock, tenants in sorted order (no lock-order deadlocks between transactions touching several tenants)."""
    pending: list[dict[str, Any]] = session.info.pop("tp_audit", [])
    if not pending:
        return 0
    for rec in pending:
        session.add(AuditEventRow(**rec))
        session.add(AuditPendingRow(tenant_id=rec["tenant_id"], event_id=rec["id"]))
    session.flush()
    if get_settings().audit_chain_mode == "inline":
        batch = max(1, get_settings().audit_chain_batch)
        for tid in sorted({rec["tenant_id"] for rec in pending}):
            while link_pending(session, tid, batch) == batch:
                pass
    return len(pending)


def install(factory: Any) -> None:  # noqa: ANN401
    """Register the hook on a sessionmaker. Must run AFTER any other before_commit hook that can record audit events."""

    @event.listens_for(factory, "before_commit")
    def _chain(session: Session) -> None:
        chain_pending(session)

    @event.listens_for(factory, "after_rollback")
    def _drop(session: Session) -> None:  # a rolled-back request leaves no audit events behind (denials are written independently)
        session.info.pop("tp_audit", None)


def outbound_blocked(db: Session, *, tenant_id: str, actor: str, kind: str, reason: str, correlation_id: str, host: str | None = None) -> None:
    """Every refused outbound destination (connector, webhook, sink, notification) leaves a record: kind + reason + host, never the full URL."""
    record(db, tenant_id=tenant_id, actor=actor, action="security.outbound_blocked", resource=f"{kind}", correlation_id=correlation_id,
           result="denied", details={"reason": reason, "host": (host or "")[:120]})


def record_independent(**kwargs: Any) -> None:
    """Write an audit event in its own transaction (used for denied/failed attempts whose main
    transaction is rolled back)."""
    tenant_id = kwargs["tenant_id"]
    try:
        with tenant_session(tenant_id) as db:
            record(db, **kwargs)
    except Exception:  # auditing must never turn a denial into a 500
        logging.getLogger("triagepilot.audit").error("failed to write independent audit event", exc_info=True)


# ------------------------------------------------------------------ the chainer


def pending_stats(db: Session, tenant_id: str, now: datetime | None = None) -> tuple[int, float]:
    """(events not yet in the chain, age in seconds of the oldest of them) for one tenant."""
    n, oldest = db.execute(select(func.count(), func.min(AuditEventRow.timestamp)).select_from(AuditPendingRow)
                           .join(AuditEventRow, AuditEventRow.id == AuditPendingRow.event_id)
                           .where(AuditPendingRow.tenant_id == tenant_id, AuditEventRow.tenant_id == tenant_id, ~exists().where(AuditChainRow.event_id == AuditEventRow.id))).one()
    if not n or oldest is None:
        return 0, 0.0
    now = now or utcnow()
    if oldest.tzinfo is None:
        oldest = oldest.replace(tzinfo=now.tzinfo)
    return int(n), max(0.0, (now - oldest).total_seconds())


def run_due(tenant_ids: list[str] | None = None) -> int:
    """One chainer pass over the active tenants: link what is pending, a batch per tenant per transaction (a hot tenant keeps going until it is caught up). Returns events linked.
    Called by the leader loop (``main._audit_chain_loop``) and, for a catch-up, by ``chain_now``."""
    from triagepilot_api.core import metrics

    s = get_settings()
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in set(tenant_ids)]
    linked, pending_total, worst = 0, 0, 0.0
    for tid in tenants:
        try:
            for _ in range(20):  # a tenant that writes faster than a batch per pass keeps its turn, bounded
                with tenant_session(tid) as db:
                    n, age = pending_stats(db, tid)
                    if n == 0:
                        break
                    worst = max(worst, age)
                    t0 = time.monotonic()
                    done = link_pending(db, tid, s.audit_chain_batch)
                metrics.AUDIT_CHAIN_SECONDS.observe(time.monotonic() - t0)
                metrics.AUDIT_CHAIN_LINKED.inc(done)
                linked += done
                if n <= done:
                    break
            else:
                with tenant_session(tid, read_only=True) as db:
                    pending_total += pending_stats(db, tid)[0]
        except Exception:  # noqa: BLE001 - one tenant never stops the others
            log.error("audit chaining failed for %s", tid, exc_info=True)
            pending_total += 1
    metrics.AUDIT_CHAIN_PENDING.set(pending_total)
    metrics.AUDIT_CHAIN_LAG.set(worst)
    metrics.AUDIT_CHAIN_LAST_RUN.set(time.time())
    return linked


def chain_now(tenant_id: str | None = None) -> int:
    """Link everything pending right now (tests, maintenance, a verification that wants the whole log): the chainer's own pass, without the lease."""
    return run_due([tenant_id] if tenant_id else None)


# ------------------------------------------------------------------ reading the chain


def with_chain(stmt: Select[Any]) -> Select[Any]:
    """``select(AuditEventRow)...`` plus each event's chain link: rows come back as (event, pos, prev_hash, hash); the last three are None while the event is still pending."""
    return stmt.add_columns(AuditChainRow.pos, AuditChainRow.prev_hash.label("chain_prev"), AuditChainRow.hash.label("chain_hash")).outerjoin(
        AuditChainRow, AuditChainRow.event_id == AuditEventRow.id)


def verify_tenant_chain(db: Session, tenant_id: str) -> tuple[bool, str | None, int]:
    """Walk the tenant's chain by position: gapless, every link continues from the one before, every hash recomputes from its event, the head agrees (hash AND count), and no stored
    event is outside both the chain and the pending tail. Returns (ok, first bad event id or reason, events checked). Covers the chained prefix; the tail is ``pending_stats``."""
    stmt = (select(AuditEventRow, AuditChainRow.pos, AuditChainRow.prev_hash, AuditChainRow.hash).join(AuditChainRow, AuditChainRow.event_id == AuditEventRow.id)
            .where(AuditChainRow.tenant_id == tenant_id).order_by(AuditChainRow.pos).execution_options(yield_per=2000))
    prev, expect, n = GENESIS_HASH, 1, 0
    for ev, pos, link_prev, link_hash in db.execute(stmt):
        n += 1
        if pos != expect or ev.tenant_id != tenant_id or (link_prev or GENESIS_HASH) != prev or compute_audit_hash(prev, hashed_fields(ev)) != link_hash:
            return False, ev.id, n
        prev, expect = link_hash, expect + 1
    head = db.get(AuditHeadRow, tenant_id)
    if (head.count if head is not None else 0) != n or (n and head is not None and head.last_hash != prev):
        return False, "head_mismatch", n
    lost = db.execute(select(AuditEventRow.id).where(AuditEventRow.tenant_id == tenant_id,
                                                      ~exists().where(AuditChainRow.tenant_id == tenant_id, AuditChainRow.event_id == AuditEventRow.id),
                                                      ~exists().where(AuditPendingRow.tenant_id == tenant_id, AuditPendingRow.event_id == AuditEventRow.id)).limit(1)).scalar_one_or_none()
    if lost is not None:  # stored, but neither linked nor waiting to be: its marker was deleted (the application role may DELETE markers)
        return False, lost, n
    stray = db.execute(select(AuditPendingRow.event_id).where(AuditPendingRow.tenant_id == tenant_id, ~exists().where(AuditEventRow.id == AuditPendingRow.event_id)).limit(1)).scalar_one_or_none()
    if stray is not None:  # a pending marker for an event that does not exist (forged)
        return False, f"orphan_pending:{stray}", n
    return True, None, n
