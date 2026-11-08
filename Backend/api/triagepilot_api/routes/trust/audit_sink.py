"""External audit sink administration (admin only). Destination secrets are write-only; changing WHERE the audit log goes needs re-authentication."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, StrictBool
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, check_reauth, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.models import AuditSinkRow
from triagepilot_api.routes.helpers import ok
from triagepilot_api.trust import audit_sink as sink_svc
from triagepilot_api.trust import secret_store

router = APIRouter(route_class=UnitOfWorkRoute, tags=["admin"])

_IDENTITY_KEYS = ("host", "port", "protocol", "endpoint", "region", "bucket", "prefix", "path_style")


class SinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["none", "syslog", "s3"]
    config: dict[str, Any] = {}
    enabled: StrictBool | None = None

    def __repr_args__(self):  # noqa: ANN204 - config can carry the secret access key
        return [("kind", self.kind), ("enabled", self.enabled)]


class SinkOut(BaseModel):
    kind: str
    config: dict[str, Any]
    enabled: bool
    last_shipped_at: datetime | None = None
    lag_events: int
    status: str
    last_error_category: str | None = None
    consecutive_failures: int = 0
    shipped_through: str | None = None  # id of the last audit event the sink acknowledged


class VerifyOut(BaseModel):
    ok: bool
    verified_through: str | None = None  # id of the last audit event verified
    broken_at: str | None = None  # id of the first event where the check failed
    checked_events: int = 0
    sink_checked: bool = False  # False: only the in-app chain could be checked (no sink / syslog cannot be read back)
    reason: str | None = None
    unchained_events: int = 0  # stored but not yet in the chain (not covered by this check; about a second of writes when the chainer is healthy)
    chained_through_pos: int = 0  # the check covers chain positions 1..this
    oldest_unchained_age_s: float = 0.0  # ok is false with reason chainer_stalled when this passes TP_AUDIT_CHAIN_STALL_S (120 s)


def _out(ctx: RequestContext, row: AuditSinkRow | None) -> SinkOut:
    if row is None:
        return SinkOut(kind="none", config={}, enabled=False, lag_events=0, status="disabled")
    cfg = dict(row.config or {})
    if row.kind == "s3":
        cfg["secret_access_key_set"] = bool(row.secret_ref)
    through = None
    if row.shipped_pos:
        from triagepilot_api.db.models import AuditChainRow

        through = ctx.db.execute(select(AuditChainRow.event_id).where(AuditChainRow.tenant_id == ctx.tenant_id, AuditChainRow.pos == row.shipped_pos)).scalar_one_or_none()
    return SinkOut(kind=row.kind, config=cfg, enabled=bool(row.enabled and row.kind != "none"), last_shipped_at=row.last_shipped_at,
                   lag_events=sink_svc.lag_events(ctx.db, ctx.tenant_id, int(row.shipped_pos or 0)) if row.kind != "none" else 0, status=sink_svc.status_of(row),
                   last_error_category=row.last_error_category, consecutive_failures=row.consecutive_failures, shipped_through=through)


@router.get("/admin/audit-sink", response_model=Envelope[SinkOut])
def get_sink(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS_READ, "audit_sink")
    return ok(ctx, _out(ctx, ctx.db.get(AuditSinkRow, ctx.tenant_id)))


@router.put("/admin/audit-sink", response_model=Envelope[SinkOut])
def put_sink(body: SinkIn, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, "audit_sink")
    check_reauth(ctx, request, required=True, resource="audit_sink")  # where the audit log goes is a re-authentication moment
    raw = dict(body.config or {})
    new_secret = raw.get("secret_access_key")
    if new_secret is not None and (not isinstance(new_secret, str) or not 8 <= len(new_secret) <= 256):
        raise ApiError("VALIDATION_ERROR", "config.secret_access_key must be a string of 8-256 characters")

    def blocked(reason: str, host: str) -> None:
        ctx.deferred_audits.append(dict(action="security.outbound_blocked", resource="audit_sink", result="denied", details={"reason": reason, "host": host[:120]}))

    cfg = sink_svc.validate_config(body.kind, raw, ctx_audit=blocked)
    row = ctx.db.execute(select(AuditSinkRow).where(AuditSinkRow.tenant_id == ctx.tenant_id).with_for_update()).scalar_one_or_none()
    before = (row.kind, {k: (row.config or {}).get(k) for k in _IDENTITY_KEYS}) if row else ("none", {})
    after = (body.kind, {k: cfg.get(k) for k in _IDENTITY_KEYS})
    enabled = body.kind != "none" and (body.enabled if body.enabled is not None else True)
    now = utcnow()
    if row is None:
        row = AuditSinkRow(tenant_id=ctx.tenant_id, kind="none", config={}, enabled=False, shipped_pos=0, shipped_seq=0, consecutive_failures=0)
        ctx.db.add(row)
    if body.kind == "s3":
        if not cfg.get("access_key_id"):
            raise ApiError("VALIDATION_ERROR", "config.access_key_id is required for an S3 sink")
        if new_secret is not None:
            row.secret_ref = secret_store.put(ctx.db, ctx.tenant_id, secret_store.ref_for(ctx.tenant_id, "audit-sink"), new_secret, ctx.user_id)
        elif not row.secret_ref or before[0] != "s3":
            raise ApiError("VALIDATION_ERROR", "config.secret_access_key is required for an S3 sink")
    elif row.secret_ref:
        secret_store.delete(ctx.db, ctx.tenant_id, row.secret_ref)  # a syslog/none sink holds no credentials
        row.secret_ref = None
    destination_changed = after != before
    row.kind, row.config, row.enabled = body.kind, cfg, enabled
    if destination_changed and body.kind != "none":
        row.shipped_pos, row.shipped_seq, row.shipped_hash, row.last_shipped_at = 0, 0, None, None  # a new destination gets the whole log, from the start, chained
    if destination_changed or not enabled:
        row.chain_error, row.consecutive_failures, row.last_error_category, row.next_attempt_at = None, 0, None, None
    elif enabled:
        row.next_attempt_at, row.consecutive_failures = None, 0
    row.updated_by, row.updated_at = ctx.user_id, now
    ctx.db.flush()
    ctx.audit("admin.audit_sink.update", "audit_sink", {"kind": body.kind, "enabled": enabled, "destination_changed": destination_changed,
                                                        "host": cfg.get("host") or cfg.get("bucket"), "rotated": new_secret is not None})
    return ok(ctx, _out(ctx, row))


@router.post("/admin/audit-sink/verify", response_model=Envelope[VerifyOut])
def verify_sink(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, "audit_sink")
    res = sink_svc.verify(ctx.db, ctx.tenant_id)
    ctx.audit("admin.audit_sink.verify", "audit_sink", {"ok": res.ok, "checked_events": res.checked_events, "sink_checked": res.sink_checked, "broken_at": res.broken_at},
              result="success" if res.ok else "failure")
    return ok(ctx, VerifyOut(ok=res.ok, verified_through=res.verified_through, broken_at=res.broken_at, checked_events=res.checked_events, sink_checked=res.sink_checked,
                             reason=res.reason, unchained_events=res.unchained, chained_through_pos=res.chained_through_pos,
                             oldest_unchained_age_s=round(res.oldest_unchained_age_s, 3)))
