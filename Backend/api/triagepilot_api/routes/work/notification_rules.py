"""Notification rules for threat-detector findings (docs/audit/detectors_api_contract.txt): route findings by category, minimum severity and detector to an existing channel.

Administrators only (``notifications:manage``, like the channels themselves). A rule points at a channel that already exists in the tenant (where data may go was approved when the channel was
created, with re-authentication); the rule only decides WHICH findings go there. Delivery, retries and the delivery log are the notification engine's (work/notifications.py).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.detector_models import NotificationRuleRow
from triagepilot_api.db.models import NotificationChannelRow, NotificationDeliveryRow
from triagepilot_api.routes.helpers import (
    MAX_LIMIT,
    Cursor,
    decode_cursor,
    idem_lookup,
    idem_store,
    idempotency_key,
    ok,
    paginate,
    request_hash,
)
from triagepilot_api.routes.work.notifications import Delivery, _delivery_out
from triagepilot_api.work import finding_notifications as fn
from triagepilot_api.work import notifications

router = APIRouter(route_class=UnitOfWorkRoute, tags=["notification-rules"])

Category = Literal["intrusion", "implant", "supply_chain", "ai_agent"]
Severity = Literal["informational", "low", "medium", "high", "critical"]
MAX_RULES = 200


class Match(BaseModel):
    model_config = ConfigDict(extra="forbid")
    categories: list[Category] = Field(default_factory=list, max_length=4)  # empty = every category
    min_severity: Severity = "informational"
    detector_ids: list[str] = Field(default_factory=list, max_length=100)  # empty = every detector


class RuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{'name': 'High and critical findings to the SOC channel', 'match': {'categories': ['implant', 'ai_agent'], 'min_severity': 'high', 'detector_ids': []}, 'channel_id': 'chn_01J8Y3KZ4N7Q2V9X5B6C0D1E2F', 'enabled': True}]})
    name: str = Field(min_length=1, max_length=200)
    match: Match = Field(default_factory=Match)
    channel_id: str = Field(min_length=1, max_length=64)
    enabled: StrictBool = True


class NotificationRule(BaseModel):
    id: str
    name: str
    match: dict[str, Any]
    channel_id: str
    channel_kind: Literal["webhook", "slack", "email"]  # deleting a channel deletes its rules (see delete_channel), so a rule always has a channel
    enabled: bool
    last_fired_at: str | None = None
    created_at: str


class RuleList(BaseModel):
    items: list[NotificationRule]
    next_cursor: str | None = None


class DeliveryList(BaseModel):
    items: list[Delivery]
    next_cursor: str | None = None


class TestAccepted(BaseModel):
    delivery_id: str


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat().replace("+00:00", "Z") if dt else None


def _out(r: NotificationRuleRow, kinds: dict[str, str]) -> NotificationRule:
    return NotificationRule(id=r.id, name=r.name, match=dict(r.match or {}), channel_id=r.channel_id, channel_kind=kinds[r.channel_id], enabled=r.enabled,
                            last_fired_at=_iso(r.last_fired_at), created_at=_iso(r.created_at) or "")


def _kinds(ctx: RequestContext) -> dict[str, str]:
    return {cid: kind for cid, kind in ctx.db.execute(select(NotificationChannelRow.id, NotificationChannelRow.kind).where(NotificationChannelRow.tenant_id == ctx.tenant_id)).all()}


def _rule(ctx: RequestContext, notification_rule_id: str, *, for_update: bool = False) -> NotificationRuleRow:
    stmt = select(NotificationRuleRow).where(NotificationRuleRow.tenant_id == ctx.tenant_id, NotificationRuleRow.id == notification_rule_id)
    r = ctx.db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()
    if r is None:
        raise not_found("notification rule")  # another tenant's rule is indistinguishable from a missing one
    return r


@router.get("/notification-rules", response_model=Envelope[RuleList])
def list_rules(ctx: RequestContext = Depends(current)):
    """The tenant's notification rules (which findings are delivered to which channel), oldest first."""
    ctx.require(Permission.NOTIFICATIONS_MANAGE, "notification_rules")
    rows = ctx.db.execute(select(NotificationRuleRow).where(NotificationRuleRow.tenant_id == ctx.tenant_id).order_by(NotificationRuleRow.created_at, NotificationRuleRow.id)).scalars().all()
    kinds = _kinds(ctx)
    return ok(ctx, RuleList(items=[_out(r, kinds) for r in rows]))


@router.post("/notification-rules", response_model=Envelope[NotificationRule], status_code=201)
def create_rule(body: RuleCreate, request: Request, ctx: RequestContext = Depends(current)):
    """Create a notification rule: a name, the match (detector, category, minimum severity) and the channel that receives the findings. Audited as `notification_rule.create`."""
    ctx.require(Permission.NOTIFICATIONS_MANAGE, "notification_rules")
    key = idempotency_key(request, required=False)  # the console sends one; a plain client may not (a repeated name is a 409 either way)
    h = request_hash(body.model_dump(mode="json"))
    if key:
        cached = idem_lookup(ctx, "notification_rule.create", key, h)
        if cached is not None:
            return cached
    channel = ctx.db.execute(select(NotificationChannelRow).where(NotificationChannelRow.tenant_id == ctx.tenant_id, NotificationChannelRow.id == body.channel_id)).scalar_one_or_none()
    if channel is None:
        raise ApiError("VALIDATION_ERROR", "channel_id is not a notification channel of this tenant")
    ids = [d.strip() for d in body.match.detector_ids]
    if any(not d or len(d) > 64 for d in ids):
        raise ApiError("VALIDATION_ERROR", "detector_ids must be non-empty strings of at most 64 characters")
    try:
        fn.check_detector_ids(ids)
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", str(exc)) from None
    name = body.name.strip()
    if not name:
        raise ApiError("VALIDATION_ERROR", "name must not be blank")
    if ctx.db.execute(select(NotificationRuleRow.id).where(NotificationRuleRow.tenant_id == ctx.tenant_id, NotificationRuleRow.name == name)).first():
        raise ApiError("CONFLICT", "a notification rule with this name already exists")
    count = len(ctx.db.execute(select(NotificationRuleRow.id).where(NotificationRuleRow.tenant_id == ctx.tenant_id)).all())
    if count >= MAX_RULES:
        raise ApiError("CONFLICT", f"at most {MAX_RULES} notification rules per tenant")
    match = {"categories": list(dict.fromkeys(body.match.categories)), "min_severity": body.match.min_severity, "detector_ids": list(dict.fromkeys(ids))}
    row = NotificationRuleRow(id=new_id("nrl"), tenant_id=ctx.tenant_id, name=name, match=match, channel_id=channel.id, enabled=body.enabled, last_fired_at=None,
                              created_by=ctx.user_id, created_at=utcnow())
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("notification_rule.create", f"notification_rule:{row.id}", {"name": name[:80], "match": match, "channel_id": channel.id, "channel_kind": channel.kind, "enabled": row.enabled})
    out = _out(row, {channel.id: channel.kind})
    if key:
        idem_store(ctx, "notification_rule.create", key, h, 201, out.model_dump(mode="json"))
    return ok(ctx, out)


@router.delete("/notification-rules/{notification_rule_id}", status_code=204)
def delete_rule(notification_rule_id: str, ctx: RequestContext = Depends(current)):
    """Delete a notification rule (204). Deliveries already made are not deleted. Audited as `notification_rule.delete`."""
    ctx.require(Permission.NOTIFICATIONS_MANAGE, f"notification_rule:{notification_rule_id}")
    row = _rule(ctx, notification_rule_id, for_update=True)
    ctx.audit("notification_rule.delete", f"notification_rule:{row.id}", {"name": row.name[:80], "channel_id": row.channel_id})
    ctx.db.delete(row)
    ctx.db.flush()
    return Response(status_code=204)


def deliver_test(tenant_id: str, delivery_id: str) -> None:
    """After the request committed: send the test through the normal sender, once. A test is never retried in the background (the same rule as a channel test)."""
    notifications.deliver_one(tenant_id, delivery_id)
    with tenant_session(tenant_id) as db:
        d = db.get(NotificationDeliveryRow, delivery_id)
        if d is not None and d.status in ("queued", "retrying"):
            d.status, d.next_attempt_at = "dead", None


@router.post("/notification-rules/{notification_rule_id}/test", response_model=Envelope[TestAccepted], status_code=202, dependencies=[Depends(limit("export"))])
def test_rule(notification_rule_id: str, request: Request, background: BackgroundTasks, ctx: RequestContext = Depends(current)):
    """Queue a test-labelled finding payload for this rule's channel through the same outbox row and sender as a real finding; the delivery log shows the outcome."""
    ctx.require(Permission.NOTIFICATIONS_MANAGE, f"notification_rule:{notification_rule_id}")
    key = idempotency_key(request, required=False)
    h = request_hash({"id": notification_rule_id})
    if key:
        cached = idem_lookup(ctx, f"notification_rule.test:{notification_rule_id}", key, h)
        if cached is not None:
            return cached
    row = _rule(ctx, notification_rule_id, for_update=True)
    channel = ctx.db.execute(select(NotificationChannelRow).where(NotificationChannelRow.tenant_id == ctx.tenant_id, NotificationChannelRow.id == row.channel_id)).scalar_one_or_none()
    if channel is None:
        raise ApiError("CONFLICT", "the rule's channel no longer exists")
    delivery = fn.enqueue_test(ctx.db, ctx.tenant_id, row, channel, utcnow())
    ctx.audit("notification_rule.test", f"notification_rule:{row.id}", {"delivery_id": delivery.id, "channel_id": channel.id, "channel_kind": channel.kind})
    background.add_task(deliver_test, ctx.tenant_id, delivery.id)
    out = TestAccepted(delivery_id=delivery.id)
    if key:
        idem_store(ctx, f"notification_rule.test:{notification_rule_id}", key, h, 202, out.model_dump(mode="json"))
    return ok(ctx, out)


@router.get("/notification-rules/{notification_rule_id}/deliveries", response_model=Envelope[DeliveryList])
def rule_deliveries(notification_rule_id: str, ctx: RequestContext = Depends(current), limit_: int = Query(50, ge=1, le=MAX_LIMIT, alias="limit"), cursor: Cursor = None):
    """The delivery log of one notification rule, newest first: when each finding was sent to the channel and whether it was delivered."""
    ctx.require(Permission.NOTIFICATIONS_MANAGE, f"notification_rule:{notification_rule_id}")
    _rule(ctx, notification_rule_id)
    off = decode_cursor(cursor)
    stmt = select(NotificationDeliveryRow).where(NotificationDeliveryRow.tenant_id == ctx.tenant_id, NotificationDeliveryRow.event == fn.EVENT,
                                                 NotificationDeliveryRow.dedup_key.startswith(f"rule:{notification_rule_id}:", autoescape=True))
    rows = ctx.db.execute(stmt.order_by(NotificationDeliveryRow.created_at.desc(), NotificationDeliveryRow.id).offset(off).limit(limit_ + 1)).scalars().all()
    page, nxt = paginate(rows, off, limit_)
    return ok(ctx, DeliveryList(items=[_delivery_out(r) for r in page], next_cursor=nxt), nxt)
