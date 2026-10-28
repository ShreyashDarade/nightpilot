"""Append-only, per-tenant hash-chained audit log (FR-013)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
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
) -> AuditEventRow:
    """Add an audit event to ``db`` in the caller's transaction (commits atomically with the mutation)."""
    head = db.execute(
        select(AuditHeadRow).where(AuditHeadRow.tenant_id == tenant_id).with_for_update()
    ).scalar_one_or_none()
    if head is None:
        head = AuditHeadRow(tenant_id=tenant_id, last_hash=GENESIS_HASH, count=0)
        db.add(head)
    prev = head.last_hash
    rec = {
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
    }
    digest = compute_audit_hash(prev, rec)
    row = AuditEventRow(**rec, prev_hash=prev, hash=digest)
    db.add(row)
    head.last_hash = digest
    head.count = (head.count or 0) + 1
    db.flush()
    return row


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
