"""Append-only, per-tenant hash-chained audit log (FR-013)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import event, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session
from tp_telemetry import GENESIS_HASH, compute_audit_hash, new_id, redact, utcnow, verify_chain

from .db.base import tenant_session
from .db.models import AuditEventRow, AuditHeadRow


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
    """Queue an audit event on ``db``'s transaction. It is written, chained and committed together with the mutation, but the per-tenant chain lock
    is taken only at the very END (``chain_pending``, run just before COMMIT), never for the length of the request: the head row is locked for one
    flush instead of for the whole handler, so concurrent requests of one tenant no longer queue behind each other's work."""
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


def _lock_head(session: Session, tenant_id: str) -> AuditHeadRow:
    stmt = select(AuditHeadRow).where(AuditHeadRow.tenant_id == tenant_id).with_for_update()
    head = session.execute(stmt).scalar_one_or_none()
    if head is None:  # first event of a tenant: create the head without racing another transaction doing the same
        dialect = session.get_bind().dialect.name
        insert = pg_insert if dialect == "postgresql" else sqlite_insert
        session.execute(insert(AuditHeadRow).values(tenant_id=tenant_id, last_hash=GENESIS_HASH, count=0).on_conflict_do_nothing())
        head = session.execute(stmt).scalar_one()
    return head


def chain_pending(session: Session) -> int:
    """Assign ``prev_hash``/``hash`` to this transaction's queued events, in order, per tenant, under the head lock; then flush so ``seq`` follows chain order.
    Called by the ``before_commit`` hook. Tenants are locked in sorted order (no lock-order deadlocks between transactions touching several tenants)."""
    pending: list[dict[str, Any]] = session.info.pop("tp_audit", [])
    if not pending:
        return 0
    by_tenant: dict[str, list[dict[str, Any]]] = {}
    for rec in pending:
        by_tenant.setdefault(rec["tenant_id"], []).append(rec)
    for tid in sorted(by_tenant):
        head = _lock_head(session, tid)
        prev = head.last_hash
        for rec in by_tenant[tid]:
            digest = compute_audit_hash(prev, rec)
            session.add(AuditEventRow(**rec, prev_hash=prev, hash=digest))
            prev = digest
        head.last_hash = prev
        head.count = (head.count or 0) + len(by_tenant[tid])
        session.flush()  # inserted in chain order while the head is locked, so seq order == chain order
    return len(pending)


def install(factory: Any) -> None:  # noqa: ANN401
    """Register the chaining hook on a sessionmaker. Must run AFTER any other before_commit hook that can record audit events."""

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
        import logging

        logging.getLogger("triagepilot.audit").error("failed to write independent audit event", exc_info=True)


def verify_tenant_chain(db: Session, tenant_id: str) -> tuple[bool, str | None, int]:
    rows = (
        db.execute(select(AuditEventRow).where(AuditEventRow.tenant_id == tenant_id).order_by(AuditEventRow.seq))
        .scalars()
        .all()
    )
    events = [
        {
            "id": r.id, "tenant_id": r.tenant_id, "actor": r.actor, "action": r.action, "resource": r.resource,
            "result": r.result, "timestamp": r.timestamp, "correlation_id": r.correlation_id,
            "source_ip": r.source_ip, "details": r.details, "prev_hash": r.prev_hash, "hash": r.hash,
        }
        for r in rows
    ]
    ok, bad = verify_chain(events)
    head = db.get(AuditHeadRow, tenant_id)
    if ok and events and head is not None and head.last_hash != events[-1]["hash"]:
        return False, "head_mismatch", len(events)
    return ok, bad, len(events)
