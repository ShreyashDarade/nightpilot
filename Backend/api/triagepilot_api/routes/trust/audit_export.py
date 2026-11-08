"""Audit export (FR-013): the tenant's audit events as JSONL or CSV, with the chain-verification metadata a recipient needs to check them without trusting us.

Only events that are already in the hash chain are exported, in chain order (``pos``); the few stored in the last moments that are not chained yet are counted in the metadata
(``unchained_tail``, header ``X-Audit-Unchained``). Every event keeps its ``seq``, ``pos``, ``prev_hash`` and ``hash``; the metadata says whether each event's hash recomputes from its own fields, whether the exported events link
to one another, and (for an unfiltered export) whether they are the tenant's COMPLETE chain ending at the live chain head. JSONL carries the metadata as a final ``_chain``
line and in headers; CSV carries it in headers only (a CSV has no room for it). The export itself is audited, and it never leaves the caller's tenant."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import iso_z, utcnow
from triagepilot.telemetry.audit_chain import GENESIS_HASH, canonical_json, compute_audit_hash, verify_chain
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.db.models import AuditChainRow, AuditEventRow, AuditHeadRow
from triagepilot_api.routes.helpers import QueryFrom, QueryTime
from triagepilot_api.trust.audit import pending_stats

router = APIRouter(route_class=UnitOfWorkRoute, tags=["audit"])

MAX_EXPORT_ROWS = 100_000
CSV_COLUMNS = ["seq", "id", "timestamp", "actor", "action", "resource", "result", "correlation_id", "source_ip", "details", "prev_hash", "hash"]


def _event(r: AuditEventRow, pos: int, prev_hash: str, hash_: str) -> dict[str, Any]:
    return {"seq": r.seq, "pos": pos, "id": r.id, "tenant_id": r.tenant_id, "timestamp": iso_z(r.timestamp), "actor": r.actor, "action": r.action, "resource": r.resource, "result": r.result,
            "correlation_id": r.correlation_id, "source_ip": r.source_ip, "details": r.details, "prev_hash": prev_hash, "hash": hash_}


def _safe_cell(v: Any) -> str:  # noqa: ANN401
    """CSV injection: a cell that a spreadsheet would read as a formula is prefixed so it is shown as text."""
    text = "" if v is None else (v if isinstance(v, str) else canonical_json(v))
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/audit-events/export", dependencies=[Depends(limit("export"))], response_class=Response, responses={200: {"description": "The audit events as JSON Lines or CSV, with the chain proof in the X-Audit-* headers", "content": {"application/x-ndjson": {"schema": {"type": "string"}}, "text/csv": {"schema": {"type": "string"}}}}})
def export_audit(ctx: RequestContext = Depends(current), format: Literal["jsonl", "csv"] = "jsonl",  # noqa: A002
                 actor: str | None = Query(None, max_length=64), resource: str | None = Query(None, max_length=200), action: str | None = Query(None, max_length=64),
                 from_: QueryFrom = None, to: QueryTime = None, limit_rows: int = Query(MAX_EXPORT_ROWS, ge=1, le=MAX_EXPORT_ROWS, alias="limit")) -> Response:
    ctx.require(Permission.AUDIT_READ, "audit")
    # CHAINED events only, in chain order (the unchained tail, about a second of writes, is reported in the metadata, not exported without a hash)
    stmt = (select(AuditEventRow, AuditChainRow.pos, AuditChainRow.prev_hash, AuditChainRow.hash).join(AuditChainRow, AuditChainRow.event_id == AuditEventRow.id)
            .where(AuditEventRow.tenant_id == ctx.tenant_id, AuditChainRow.tenant_id == ctx.tenant_id))  # the tenant comes from the token, never from a parameter
    if actor:
        stmt = stmt.where(AuditEventRow.actor == actor)
    if resource:
        stmt = stmt.where(AuditEventRow.resource == resource)
    if action:
        stmt = stmt.where(AuditEventRow.action == action)
    if from_:
        stmt = stmt.where(AuditEventRow.timestamp >= from_)
    if to:
        stmt = stmt.where(AuditEventRow.timestamp <= to)
    rows = list(ctx.db.execute(stmt.order_by(AuditChainRow.pos).limit(limit_rows + 1).execution_options(yield_per=2000)).all())
    truncated = len(rows) > limit_rows
    rows = rows[:limit_rows]
    events = [_event(r, pos, link_prev, link_hash) for r, pos, link_prev, link_hash in rows]
    unchained = pending_stats(ctx.db, ctx.tenant_id)
    subset = bool(actor or resource or action)  # a filtered subset has gaps by definition: it can be checked event by event, not as a chain
    hashes_ok = all(compute_audit_hash(e["prev_hash"], e) == e["hash"] for e in events)
    linked: bool | None = None
    if events and not subset:
        linked = all((events[i]["prev_hash"] or GENESIS_HASH) == events[i - 1]["hash"] for i in range(1, len(events)))
    head = ctx.db.get(AuditHeadRow, ctx.tenant_id)
    complete = False
    if not subset and not from_ and not to and not truncated:
        ok_chain, _bad = verify_chain(events)
        complete = bool(ok_chain and head is not None and len(events) == head.count and (not events or events[-1]["hash"] == head.last_hash))
    meta = {
        "tenant_id": ctx.tenant_id, "exported_at": iso_z(utcnow()), "exported_by": ctx.user_id, "count": len(events), "truncated": truncated,
        "filters": {k: v for k, v in (("actor", actor), ("resource", resource), ("action", action), ("from", from_.isoformat() if from_ else None), ("to", to.isoformat() if to else None)) if v},
        "first_seq": events[0]["seq"] if events else None, "last_seq": events[-1]["seq"] if events else None,
        "first_prev_hash": (events[0]["prev_hash"] or GENESIS_HASH) if events else None, "last_hash": events[-1]["hash"] if events else None,
        "event_hashes_valid": hashes_ok, "linked": linked, "complete_chain": complete,
        "chain_head": {"count": head.count, "last_hash": head.last_hash} if head else None,
        "unchained_tail": {"events": unchained[0], "oldest_age_seconds": round(unchained[1], 3), "chainer_stalled": bool(unchained[0] and unchained[1] > get_settings().audit_chain_stall_s)},  # stored but not yet hash-chained: NOT in this export
        "algorithm": "hash = sha256(prev_hash + canonical_json({id, tenant_id, actor, action, resource, result, timestamp, correlation_id, source_ip, details})); genesis prev_hash = 64 zeros",
    }
    if format == "jsonl":
        body_text = "".join(canonical_json(e) + "\n" for e in events)
        payload = body_text + canonical_json({"_chain": meta}) + "\n"
        media, ext = "application/x-ndjson", "jsonl"
    else:
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(CSV_COLUMNS)
        for e in events:
            w.writerow([_safe_cell(e[c]) for c in CSV_COLUMNS])
        body_text = buf.getvalue()
        payload, media, ext = body_text, "text/csv; charset=utf-8", "csv"
    digest = hashlib.sha256(body_text.encode("utf-8")).hexdigest()  # over the events only (the trailer is metadata about them)
    ctx.audit("audit.export", f"audit:{ctx.tenant_id}", {"format": format, "count": len(events), "truncated": truncated, "complete_chain": complete, "filters": meta["filters"],
                                                         "sha256": digest})
    headers = {
        "Content-Disposition": f'attachment; filename="audit-{ctx.tenant_id}-{utcnow().strftime("%Y%m%dT%H%M%SZ")}.{ext}"', "Cache-Control": "no-store",
        "X-Export-SHA256": digest, "X-Audit-Count": str(len(events)), "X-Audit-Truncated": str(truncated).lower(), "X-Audit-Event-Hashes-Valid": str(hashes_ok).lower(),
        "X-Audit-Complete-Chain": str(complete).lower(), "X-Audit-Last-Hash": meta["last_hash"] or "", "X-Audit-Head-Hash": (head.last_hash if head else "") or "", "X-Audit-Unchained": str(unchained[0]),
    }
    return Response(content=payload.encode("utf-8"), media_type=media, headers=headers)


_ = json
