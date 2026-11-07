"""Ticketing connectors (Jira, ServiceNow): a case's external tickets and the per-attempt delivery history (FR-017). Configuration itself is the normal
connector lifecycle (``/v1/connectors``); these routes only read state and re-queue a given-up delivery. Nothing here ever returns a credential."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from tp_authz import Permission

from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import CaseRow
from triagepilot_api.db.ticketing_models import TicketAttemptRow, TicketDeliveryRow, TicketLinkRow
from triagepilot_api.routes.helpers import MAX_LIMIT, decode_cursor, get_or_404, ok, paginate
from triagepilot_api.work import ticketing as ticketing_runtime

router = APIRouter(route_class=UnitOfWorkRoute, tags=["ticketing"])

STATUSES = ("queued", "retrying", "delivered", "dead")


class ExternalTicket(BaseModel):
    id: str  # the link id
    case_id: str
    connector_id: str
    system: str  # jira | servicenow
    status: str  # pending | created | failed
    external_id: str | None = None
    external_key: str | None = None
    url: str | None = None
    trigger: str
    last_error_category: str | None = None
    created_at: datetime
    updated_at: datetime


class TicketAttempt(BaseModel):
    attempt: int
    at: datetime
    outcome: str  # delivered | adopted | retrying | dead
    http_status: int | None = None
    category: str | None = None
    retry_after_s: float | None = None
    duration_ms: int = 0


class TicketDelivery(BaseModel):
    id: str
    connector_id: str
    case_id: str
    link_id: str
    op: str  # create | comment | close
    trigger: str
    action_request_id: str | None = None
    status: str  # queued | retrying | delivered | dead
    attempts: int
    next_attempt_at: datetime | None = None
    last_http_status: int | None = None
    last_error_category: str | None = None
    created_at: datetime
    delivered_at: datetime | None = None
    history: list[TicketAttempt] = []


def _link_out(r: TicketLinkRow) -> ExternalTicket:
    return ExternalTicket(id=r.id, case_id=r.case_id, connector_id=r.connector_id, system=r.system, status=r.status, external_id=r.external_id,
                          external_key=r.external_key, url=r.url, trigger=r.trigger, last_error_category=r.last_error_category, created_at=r.created_at,
                          updated_at=r.updated_at)


def _deliveries_out(ctx: RequestContext, rows: list[TicketDeliveryRow]) -> list[TicketDelivery]:
    hist: dict[str, list[TicketAttempt]] = {r.id: [] for r in rows}
    if rows:
        for a in ctx.db.execute(select(TicketAttemptRow).where(TicketAttemptRow.tenant_id == ctx.tenant_id, TicketAttemptRow.delivery_id.in_(list(hist)))
                                .order_by(TicketAttemptRow.delivery_id, TicketAttemptRow.attempt, TicketAttemptRow.at)).scalars():
            hist[a.delivery_id].append(TicketAttempt(attempt=a.attempt, at=a.at, outcome=a.outcome, http_status=a.http_status, category=a.category,
                                                     retry_after_s=a.retry_after_s, duration_ms=a.duration_ms))
    return [TicketDelivery(id=r.id, connector_id=r.connector_id, case_id=r.case_id, link_id=r.link_id, op=r.op, trigger=r.trigger, action_request_id=r.action_request_id,
                           status=r.status, attempts=r.attempts, next_attempt_at=r.next_attempt_at, last_http_status=r.last_http_status,
                           last_error_category=r.last_error_category, created_at=r.created_at, delivered_at=r.delivered_at, history=hist[r.id]) for r in rows]


@router.get("/cases/{case_id}/tickets", response_model=Envelope[list[ExternalTicket]])
def case_tickets(case_id: str, ctx: RequestContext = Depends(current)):
    # contract (gap-closure roles): analyst_l1+ and auditor read; customer_viewer is denied (it holds cases:read but not connectors:read)
    ctx.require(Permission.CASES_READ, f"case:{case_id}")
    ctx.require(Permission.CONNECTORS_READ, f"case:{case_id}")
    get_or_404(ctx.db, CaseRow, ctx, case_id, "case")
    rows = ctx.db.execute(select(TicketLinkRow).where(TicketLinkRow.tenant_id == ctx.tenant_id, TicketLinkRow.case_id == case_id)
                          .order_by(TicketLinkRow.created_at)).scalars().all()
    return ok(ctx, [_link_out(r) for r in rows])


@router.get("/ticket-deliveries", response_model=Envelope[list[TicketDelivery]])
def list_deliveries(ctx: RequestContext = Depends(current), case_id: str | None = None, connector_id: str | None = None, status: str | None = None,
                    op: str | None = None, limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: str | None = None):
    # contract (gap-closure roles): soc_manager, admin and auditor read the delivery log -- the same audience as the notification delivery log
    ctx.require(Permission.NOTIFICATIONS_READ, "ticket_deliveries")
    if status and status not in STATUSES:
        raise ApiError("VALIDATION_ERROR", "status must be queued, retrying, delivered or dead")
    if op and op not in ("create", "comment", "close"):
        raise ApiError("VALIDATION_ERROR", "op must be create, comment or close")
    off = decode_cursor(cursor)
    stmt = select(TicketDeliveryRow).where(TicketDeliveryRow.tenant_id == ctx.tenant_id)
    if case_id:
        stmt = stmt.where(TicketDeliveryRow.case_id == case_id)
    if connector_id:
        stmt = stmt.where(TicketDeliveryRow.connector_id == connector_id)
    if status:
        stmt = stmt.where(TicketDeliveryRow.status == status)
    if op:
        stmt = stmt.where(TicketDeliveryRow.op == op)
    rows = ctx.db.execute(stmt.order_by(TicketDeliveryRow.created_at.desc(), TicketDeliveryRow.id).offset(off).limit(limit + 1)).scalars().all()
    page, nxt = paginate(list(rows), off, limit)
    return ok(ctx, _deliveries_out(ctx, page), nxt)


@router.post("/ticket-deliveries/{delivery_id}/retry", response_model=Envelope[TicketDelivery])
def retry_delivery(delivery_id: str, ctx: RequestContext = Depends(current)):
    """Put a dead delivery back in the queue (the background sender attempts it again with a fresh attempt budget)."""
    # contract (gap-closure roles): soc_manager and admin. actions:approve is held by exactly those two roles: re-sending to the ticket system is the
    # same kind of decision as releasing an approved action. (A dedicated tickets:retry permission is proposed in the ticketing report.)
    ctx.require(Permission.ACTIONS_APPROVE, f"ticket_delivery:{delivery_id}")
    d = ticketing_runtime.requeue(ctx.db, ctx.tenant_id, delivery_id)
    if d is None:
        raise not_found("ticket delivery")
    ctx.audit("ticket_delivery.retry", f"ticket_delivery:{d.id}", {"connector_id": d.connector_id, "op": d.op, "case_id": d.case_id})
    ctx.db.flush()
    return ok(ctx, _deliveries_out(ctx, [d])[0])
