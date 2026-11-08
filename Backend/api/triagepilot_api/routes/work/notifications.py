"""Notification channels (signed webhook, e-mail, Slack-compatible) and the delivery log. Secrets are write-only: a signing secret, an SMTP password or a Slack
webhook URL is accepted on create/update and never returned, logged or audited. Changing WHERE data goes (create, destination, secret) needs re-authentication."""

from __future__ import annotations

import re
import secrets
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, check_reauth, current
from triagepilot_api.core import net_guard
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.db.detector_models import NotificationRuleRow
from triagepilot_api.db.models import NotificationChannelRow, NotificationDeliveryRow
from triagepilot_api.routes.helpers import MAX_LIMIT, Cursor, decode_cursor, ok, paginate
from triagepilot_api.trust import secret_store
from triagepilot_api.work import notifications

router = APIRouter(route_class=UnitOfWorkRoute, tags=["notifications"])

_EMAIL = re.compile(r"^[^@\s<>,;\r\n]{1,64}@[^@\s<>,;\r\n]{1,255}\.[^@\s<>,;\r\n]{2,63}$")
Kind = Literal["webhook", "email", "slack"]
CONFIG_KEYS = {
    "webhook": {"url", "timeout_s"},
    "slack": set(),
    "email": {"smtp_host", "smtp_port", "tls", "from", "to", "username"},
}


class ChannelCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    name: str = Field(min_length=1, max_length=200)
    config: dict[str, Any] = {}
    secret: str | None = Field(default=None, max_length=2048, json_schema_extra={"writeOnly": True}, repr=False)  # webhook: signing secret | slack: webhook URL | email: SMTP password
    events: list[str] = Field(default_factory=lambda: list(notifications.EVENTS))
    enabled: StrictBool = True

    def __repr_args__(self):  # noqa: ANN204
        return [("kind", self.kind), ("name", self.name)]


class ChannelPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    config: dict[str, Any] | None = None
    secret: str | None = Field(default=None, max_length=2048, json_schema_extra={"writeOnly": True}, repr=False)
    events: list[str] | None = None
    enabled: StrictBool | None = None

    def __repr_args__(self):  # noqa: ANN204
        return []


class LastDelivery(BaseModel):
    at: datetime | str
    status: str
    http_status: int | None = None
    error_category: str | None = None


class Channel(BaseModel):
    id: str
    kind: str
    name: str
    config: dict[str, Any]
    enabled: bool
    events: list[str]
    has_secret: bool
    last_delivery: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime


class ChannelCreated(Channel):
    signing_secret: str | None = None  # a webhook channel created without a secret gets one; shown ONCE here


class Delivery(BaseModel):
    id: str
    channel_id: str
    kind: str
    event: str
    summary: str
    status: str
    attempts: int
    next_attempt_at: datetime | None = None
    last_http_status: int | None = None
    last_error_category: str | None = None
    created_at: datetime
    delivered_at: datetime | None = None
    test: bool = False  # a test send (a channel's or a rule's): never retried in the background


class TestOut(BaseModel):
    ok: bool
    delivery_id: str
    status: str
    http_status: int | None = None
    error_category: str | None = None


def _out(r: NotificationChannelRow) -> Channel:
    return Channel(id=r.id, kind=r.kind, name=r.name, config=dict(r.config or {}), enabled=r.enabled, events=list(r.events or []), has_secret=bool(r.secret_ref),
                   last_delivery=r.last_delivery, created_at=r.created_at, updated_at=r.updated_at)


def _delivery_out(r: NotificationDeliveryRow) -> Delivery:
    return Delivery(id=r.id, channel_id=r.channel_id, kind=r.kind, event=r.event, summary=notifications.headline(r.event, (r.payload or {}).get("data", {}))[:300], status=r.status,
                    attempts=r.attempts, next_attempt_at=r.next_attempt_at, last_http_status=r.last_http_status, last_error_category=r.last_error_category,
                    created_at=r.created_at, delivered_at=r.delivered_at, test=r.event == "test" or bool(((r.payload or {}).get("data") or {}).get("test")))


def _dest(ctx: RequestContext, url: str, kind: str) -> None:
    if urlparse(url).scheme not in ("http", "https") or not urlparse(url).hostname:
        raise ApiError("VALIDATION_ERROR", f"{kind} URL must be an http(s) URL")
    try:
        net_guard.check_url(url)
    except net_guard.OutboundBlocked as e:
        if e.reason == "unresolvable":
            return
        ctx.deferred_audits.append(dict(action="security.outbound_blocked", resource=f"notification:{kind}", result="denied",
                                        details={"reason": e.reason, "host": (urlparse(url).hostname or "")[:120]}))
        raise ApiError("VALIDATION_ERROR", f"the destination is not allowed ({e.reason}); ask an administrator to allow-list it (TP_OUTBOUND_ALLOW)") from None


def _validate(ctx: RequestContext, kind: str, config: dict[str, Any], secret: str | None, *, creating: bool) -> dict[str, Any]:
    unknown = sorted(set(config) - CONFIG_KEYS[kind])
    if unknown:
        raise ApiError("VALIDATION_ERROR", f"unknown setting(s) for a {kind} channel: {', '.join(unknown)}", [{"allowed": sorted(CONFIG_KEYS[kind])}])
    cfg = dict(config)
    if kind == "webhook":
        if "url" not in cfg and creating:
            raise ApiError("VALIDATION_ERROR", "a webhook channel needs config.url")
        if "url" in cfg:
            _dest(ctx, str(cfg["url"]), "webhook")
        if "timeout_s" in cfg and (isinstance(cfg["timeout_s"], bool) or not isinstance(cfg["timeout_s"], int | float) or not 1 <= cfg["timeout_s"] <= 30):
            raise ApiError("VALIDATION_ERROR", "timeout_s must be between 1 and 30")
    elif kind == "slack":
        if creating and not secret:
            raise ApiError("VALIDATION_ERROR", "a Slack channel needs 'secret' = the incoming webhook URL")
        if secret:
            _dest(ctx, secret, "slack")
    else:
        if creating:
            for k in ("smtp_host", "from", "to"):
                if not cfg.get(k):
                    raise ApiError("VALIDATION_ERROR", f"an e-mail channel needs config.{k}")
        host = cfg.get("smtp_host")
        port = cfg.get("smtp_port", 587)
        tls = cfg.get("tls", "starttls")
        if host is not None and (not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host)):
            raise ApiError("VALIDATION_ERROR", "smtp_host must be a hostname or IP address")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ApiError("VALIDATION_ERROR", "smtp_port must be between 1 and 65535")
        if tls not in ("starttls", "ssl", "none"):
            raise ApiError("VALIDATION_ERROR", "tls must be starttls, ssl or none")
        if "from" in cfg and (not isinstance(cfg["from"], str) or not _EMAIL.match(cfg["from"])):
            raise ApiError("VALIDATION_ERROR", "from must be a plain e-mail address")
        if "to" in cfg:
            to = cfg["to"]
            if not isinstance(to, list) or not 1 <= len(to) <= 20 or any(not isinstance(a, str) or not _EMAIL.match(a) for a in to):
                raise ApiError("VALIDATION_ERROR", "to must be 1-20 plain e-mail addresses")
        if host:
            try:
                net_guard.check_host(host, port, plain=(tls == "none"))
            except net_guard.OutboundBlocked as e:
                if e.reason != "unresolvable":
                    ctx.deferred_audits.append(dict(action="security.outbound_blocked", resource="notification:email", result="denied",
                                                    details={"reason": e.reason, "host": host[:120]}))
                    raise ApiError("VALIDATION_ERROR", f"the SMTP server is not allowed ({e.reason}); ask an administrator to allow-list it (TP_OUTBOUND_ALLOW)") from None
        if "username" in cfg and (not isinstance(cfg["username"], str) or len(cfg["username"]) > 200 or re.search(r"[\r\n]", cfg["username"])):
            raise ApiError("VALIDATION_ERROR", "username must be a single-line string up to 200 characters")
    return cfg


def _events(events: list[str]) -> list[str]:
    bad = sorted(set(events) - set(notifications.EVENTS))
    if bad or not events:
        raise ApiError("VALIDATION_ERROR", f"events must be a non-empty subset of: {', '.join(notifications.EVENTS)}", [{"unknown": bad}])
    return [e for e in notifications.EVENTS if e in set(events)]


def _row(ctx: RequestContext, channel_id: str, *, for_update: bool = False) -> NotificationChannelRow:
    stmt = select(NotificationChannelRow).where(NotificationChannelRow.tenant_id == ctx.tenant_id, NotificationChannelRow.id == channel_id)
    r = ctx.db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()
    if r is None:
        raise not_found("notification channel")
    return r


@router.get("/notification-channels", response_model=Envelope[list[Channel]])
def list_channels(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.NOTIFICATIONS_READ, "notification_channels")
    rows = ctx.db.execute(select(NotificationChannelRow).where(NotificationChannelRow.tenant_id == ctx.tenant_id).order_by(NotificationChannelRow.created_at)).scalars().all()
    return ok(ctx, [_out(r) for r in rows])


@router.post("/notification-channels", response_model=Envelope[ChannelCreated], status_code=201)
def create_channel(body: ChannelCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.NOTIFICATIONS_MANAGE, "notification_channels")
    check_reauth(ctx, request, required=True, resource="notification_channels")
    cfg = _validate(ctx, body.kind, body.config, body.secret, creating=True)
    events = _events(body.events)
    cid = new_id("chn")
    secret, shown = body.secret, None
    if body.kind == "webhook" and not secret:
        secret = shown = "tpwh_" + secrets.token_urlsafe(32)
    ref = secret_store.put(ctx.db, ctx.tenant_id, secret_store.ref_for(ctx.tenant_id, f"notif-{cid}"), secret, ctx.user_id) if secret else None
    now = utcnow()
    row = NotificationChannelRow(id=cid, tenant_id=ctx.tenant_id, kind=body.kind, name=body.name.strip(), config=cfg, secret_ref=ref, events=events, enabled=body.enabled,
                                 last_delivery=None, created_by=ctx.user_id, created_at=now, updated_at=now)
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("notification_channel.create", f"notification_channel:{cid}", {"kind": body.kind, "events": events, "enabled": body.enabled, "authenticated": bool(ref),
                                                                              "host": urlparse(str(cfg.get("url", ""))).hostname or cfg.get("smtp_host")})
    return ok(ctx, ChannelCreated(**_out(row).model_dump(), signing_secret=shown))


@router.get("/notification-channels/{channel_id}", response_model=Envelope[Channel])
def get_channel(channel_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.NOTIFICATIONS_READ, f"notification_channel:{channel_id}")
    return ok(ctx, _out(_row(ctx, channel_id)))


@router.patch("/notification-channels/{channel_id}", response_model=Envelope[Channel])
def patch_channel(channel_id: str, body: ChannelPatch, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.NOTIFICATIONS_MANAGE, f"notification_channel:{channel_id}")
    if all(v is None for v in (body.name, body.config, body.secret, body.events, body.enabled)):
        raise ApiError("VALIDATION_ERROR", "nothing to change")
    row = _row(ctx, channel_id, for_update=True)
    changed: list[str] = []
    if body.config is not None or body.secret is not None:
        check_reauth(ctx, request, required=True, resource=f"notification_channel:{channel_id}")  # changing WHERE data goes is a re-authentication moment
    if body.config is not None:
        cfg = _validate(ctx, row.kind, body.config, None, creating=False)
        if row.kind == "email":
            merged = {**(row.config or {}), **cfg}
            cfg = merged
        elif row.kind == "webhook":
            cfg = {**(row.config or {}), **cfg}
        if cfg != row.config:
            changed += sorted(k for k in set(cfg) | set(row.config or {}) if cfg.get(k) != (row.config or {}).get(k))
            row.config = cfg
    if body.secret is not None:
        _validate(ctx, row.kind, {}, body.secret, creating=False)
        row.secret_ref = secret_store.put(ctx.db, ctx.tenant_id, row.secret_ref or secret_store.ref_for(ctx.tenant_id, f"notif-{row.id}"), body.secret, ctx.user_id)
        changed.append("secret")
    if body.name is not None and body.name.strip() != row.name:
        row.name, changed = body.name.strip(), [*changed, "name"]
    if body.events is not None:
        ev = _events(body.events)
        if ev != row.events:
            row.events, changed = ev, [*changed, "events"]
    if body.enabled is not None and body.enabled != row.enabled:
        row.enabled, changed = body.enabled, [*changed, "enabled"]
    if changed:
        row.updated_at = utcnow()
        ctx.audit("notification_channel.update", f"notification_channel:{row.id}", {"changed": changed})  # names of what changed, never values
    ctx.db.flush()
    return ok(ctx, _out(row))


@router.delete("/notification-channels/{channel_id}", response_model=Envelope[dict])
def delete_channel(channel_id: str, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.NOTIFICATIONS_MANAGE, f"notification_channel:{channel_id}")
    check_reauth(ctx, request, required=True, resource=f"notification_channel:{channel_id}")
    row = _row(ctx, channel_id, for_update=True)
    if row.secret_ref:
        secret_store.delete(ctx.db, ctx.tenant_id, row.secret_ref)
    removed_rules = ctx.db.query(NotificationRuleRow).filter(NotificationRuleRow.tenant_id == ctx.tenant_id, NotificationRuleRow.channel_id == row.id).delete(synchronize_session=False)  # a rule without its channel routes nowhere
    ctx.audit("notification_channel.delete", f"notification_channel:{row.id}", {"kind": row.kind, "name": row.name, **({"rules_removed": removed_rules} if removed_rules else {})})
    ctx.db.delete(row)
    ctx.db.flush()
    return ok(ctx, {"id": channel_id, "deleted": True})


@router.post("/notification-channels/{channel_id}/test", response_model=Envelope[TestOut], dependencies=[Depends(limit("export"))])
def test_channel(channel_id: str, ctx: RequestContext = Depends(current)):
    """Send a clearly-labelled test message now and record it in the delivery log (no retries for tests)."""
    ctx.require(Permission.NOTIFICATIONS_MANAGE, f"notification_channel:{channel_id}")
    row = _row(ctx, channel_id, for_update=True)
    now = utcnow()
    did = new_id("ntf")
    payload = notifications._envelope(did, ctx.tenant_id, "test", {"message": f"Test message for channel '{row.name}', sent by an administrator."}, now)  # noqa: SLF001
    res = notifications.send(row.kind, dict(row.config or {}), secret_store.get(ctx.db, ctx.tenant_id, row.secret_ref), payload)
    d = NotificationDeliveryRow(id=did, tenant_id=ctx.tenant_id, channel_id=row.id, kind=row.kind, event="test", dedup_key=f"test:{did}", payload=payload,
                                status="queued", attempts=0, next_attempt_at=now, created_at=now)
    ctx.db.add(d)
    ctx.db.flush()
    notifications.record_attempt(ctx.db, d, row, res, now)
    if d.status in ("retrying", "queued"):
        d.status, d.next_attempt_at = "dead", None  # a test is never retried in the background
    ctx.audit("notification_channel.test", f"notification_channel:{row.id}", {"ok": res.ok, "category": res.category, "http_status": res.http_status})
    return ok(ctx, TestOut(ok=res.ok, delivery_id=did, status=d.status, http_status=res.http_status, error_category=res.category))


@router.get("/notification-deliveries", response_model=Envelope[list[Delivery]])
def list_deliveries(ctx: RequestContext = Depends(current), channel_id: str | None = None, status: Literal["queued", "retrying", "delivered", "dead"] | None = None, event: str | None = None,
                    limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: Cursor = None):  # noqa: A002
    ctx.require(Permission.NOTIFICATIONS_READ, "notification_deliveries")
    off = decode_cursor(cursor)
    stmt = select(NotificationDeliveryRow).where(NotificationDeliveryRow.tenant_id == ctx.tenant_id)
    if channel_id:
        stmt = stmt.where(NotificationDeliveryRow.channel_id == channel_id)
    if status:
        stmt = stmt.where(NotificationDeliveryRow.status == status)
    if event:
        stmt = stmt.where(NotificationDeliveryRow.event == event)
    rows = ctx.db.execute(stmt.order_by(NotificationDeliveryRow.created_at.desc(), NotificationDeliveryRow.id).offset(off).limit(limit + 1)).scalars().all()
    page, nxt = paginate(rows, off, limit)
    return ok(ctx, [_delivery_out(r) for r in page], nxt)


@router.post("/notification-deliveries/{delivery_id}/retry", response_model=Envelope[Delivery])
def retry_delivery(delivery_id: str, ctx: RequestContext = Depends(current)):
    """Put a dead delivery back in the queue (it is attempted again by the background sender with a fresh attempt budget)."""
    ctx.require(Permission.NOTIFICATIONS_MANAGE, f"notification_delivery:{delivery_id}")
    d = ctx.db.execute(select(NotificationDeliveryRow).where(NotificationDeliveryRow.tenant_id == ctx.tenant_id, NotificationDeliveryRow.id == delivery_id).with_for_update()).scalar_one_or_none()
    if d is None:
        raise not_found("notification delivery")
    if d.status != "dead" or d.event == "test":
        raise ApiError("CONFLICT", "only a dead (given-up) delivery can be retried")
    d.status, d.attempts, d.next_attempt_at, d.last_error_category = "queued", 0, utcnow(), None
    ctx.audit("notification_delivery.retry", f"notification_delivery:{d.id}", {"channel_id": d.channel_id, "event": d.event})
    ctx.db.flush()
    return ok(ctx, _delivery_out(d))
