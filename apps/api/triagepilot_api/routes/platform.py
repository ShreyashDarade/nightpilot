from __future__ import annotations

import os
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select, text
from tp_authz import Permission
from tp_telemetry import utcnow
from triagepilot_schemas import AuditEvent, Overview, Priority, TrendPoint

from ..context import RequestContext, UnitOfWorkRoute, current
from ..db.models import (
    ActionRequestRow,
    AlertRow,
    AuditEventRow,
    CaseRow,
    ConnectorRow,
    InvestigationRunRow,
)
from ..envelope import Envelope
from ..errors import ApiError
from ..killswitch import engaged_for, state_dict
from ..serializers import audit_out
from ..services import queue
from .common import MAX_LIMIT, decode_cursor, ok, paginate

router = APIRouter(route_class=UnitOfWorkRoute, tags=["platform"])
_WINDOWS = {"1h": 1, "6h": 6, "24h": 24, "7d": 168, "30d": 720}


def model_gateway_status() -> dict[str, Any]:
    """Resolved model-gateway state (what will actually run), not the raw env var. No key material is ever included."""
    try:
        from tp_investigations import get_default_gateway  # type: ignore[import-not-found]

        d = get_default_gateway().describe()
        # degraded: a hosted provider was requested (anthropic/auto) but the gateway resolved to deterministic (e.g. no key)
        degraded = d.get("requested") in {"anthropic", "auto"} and d.get("provider") == "deterministic"
        out: dict[str, Any] = {"status": "degraded" if degraded else "ok", "provider": d.get("provider", "deterministic"), "degraded": degraded}
        if d.get("reason") and degraded:
            out["reason"] = d["reason"]
        return out
    except ImportError:
        provider = os.environ.get("TRIAGEPILOT_MODEL_PROVIDER", "deterministic") or "deterministic"
        degraded = provider == "anthropic" and not os.environ.get("ANTHROPIC_API_KEY")
        return {"status": "degraded" if degraded else "ok", "provider": provider, "degraded": degraded}


@router.get("/overview", response_model=Envelope[Overview])
def overview(ctx: RequestContext = Depends(current), window: str = "24h"):
    ctx.require(Permission.OVERVIEW_READ, "overview")
    if window not in _WINDOWS:
        raise ApiError("VALIDATION_ERROR", f"window must be one of {sorted(_WINDOWS)}")
    now = utcnow()
    hours = _WINDOWS[window]
    since = now - timedelta(hours=hours)
    tid = ctx.tenant_id
    open_alerts = ctx.db.execute(
        select(AlertRow.priority, func.count()).where(AlertRow.tenant_id == tid, AlertRow.status.notin_(["closed", "suppressed"]))
        .group_by(AlertRow.priority)
    ).all()
    by_prio = {p: 0 for p in Priority}
    for prio, n in open_alerts:
        by_prio[Priority(prio)] = int(n)
    firsts = ctx.db.execute(select(AlertRow.first_seen).where(AlertRow.tenant_id == tid, AlertRow.first_seen >= since)).scalars().all()
    step = timedelta(hours=1 if hours <= 48 else 24)
    buckets: Counter[datetime] = Counter()
    start = since.replace(minute=0, second=0, microsecond=0)
    for f in firsts:
        buckets[start + ((f - start) // step) * step] += 1
    trend, t = [], start
    while t <= now:
        trend.append(TrendPoint(t=t, value=float(buckets.get(t, 0))))
        t += step
    runs = ctx.db.execute(select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == tid, InvestigationRunRow.created_at >= since)).scalars().all()
    running = ctx.db.execute(select(func.count()).select_from(InvestigationRunRow).where(
        InvestigationRunRow.tenant_id == tid, InvestigationRunRow.status.in_(["queued", "running"]))).scalar_one()
    day = now - timedelta(hours=24)
    completed = sum(1 for r in runs if r.status in {"completed", "degraded", "needs_review"} and r.finished_at and r.finished_at >= day)
    triage = [(r.started_at - r.created_at).total_seconds() for r in runs if r.started_at]
    pending = [a for a in ctx.db.execute(select(ActionRequestRow).where(
        ActionRequestRow.tenant_id == tid, ActionRequestRow.status == "pending_approval")).scalars() if a.expires_at > now]
    open_cases = ctx.db.execute(select(func.count()).select_from(CaseRow).where(
        CaseRow.tenant_id == tid, CaseRow.status.notin_(["resolved", "closed"]))).scalar_one()
    breaches = ctx.db.execute(select(func.count()).select_from(CaseRow).where(
        CaseRow.tenant_id == tid, CaseRow.status.notin_(["resolved", "closed"]), CaseRow.sla_due_at < now)).scalar_one()
    conns = ctx.db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tid)).scalars().all()
    techs: Counter[str] = Counter()
    for (tl,) in ctx.db.execute(select(AlertRow.attack_techniques).where(AlertRow.tenant_id == tid, AlertRow.last_seen >= since)):
        techs.update(tl)
    usage = [u for r in runs if r.created_at >= day for u in r.usage]
    lat = sorted(int(u.get("latency_ms", 0)) for u in usage)
    mg = model_gateway_status()
    return ok(ctx, Overview(
        window=window, open_alerts_by_priority=by_prio, alerts_trend=trend,
        mean_time_to_triage_s=(sum(triage) / len(triage)) if triage else None,
        investigations_running=int(running), investigations_completed_24h=completed, pending_approvals=len(pending),
        open_cases=int(open_cases), sla_breaches=int(breaches),
        connector_health=[{"connector_id": c.id, "name": c.name, "status": "paused" if c.paused else c.health.get("status", "healthy")} for c in conns],
        model_health={**mg, "p95_latency_ms": lat[int(0.95 * (len(lat) - 1))] if lat else None,
                      "spend_24h_usd": round(sum(float(u.get("cost_usd", 0)) for u in usage), 4)},
        top_techniques=[{"technique": k, "count": v} for k, v in techs.most_common(8)],
    ))


class Health(BaseModel):
    api: str
    db: str
    queue: str
    search: str
    model_gateway: dict[str, Any]
    kill_switch: dict[str, Any] = {"engaged": False}


@router.get("/system/health", response_model=Envelope[Health])
def system_health(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.SYSTEM_READ, "system")
    try:
        ctx.db.execute(text("SELECT 1"))
        db_ok = "ok"
    except Exception:  # noqa: BLE001
        db_ok = "down"
    q = queue()
    return ok(ctx, Health(
        api="ok", db=db_ok, queue="ok" if q.ping() else "down",
        search="ok" if ctx.db.get_bind().dialect.name == "postgresql" else "basic",
        model_gateway=model_gateway_status(), kill_switch=state_dict(engaged_for(ctx.db, ctx.tenant_id)),
    ))


@router.get("/audit-events", response_model=Envelope[list[AuditEvent]])
def audit_events(
    ctx: RequestContext = Depends(current), actor: str | None = None, resource: str | None = None,
    action: str | None = None, from_: datetime | None = Query(None, alias="from"), to: datetime | None = None,
    limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: str | None = None,
):
    ctx.require(Permission.AUDIT_READ, "audit")
    off = decode_cursor(cursor)
    stmt = select(AuditEventRow).where(AuditEventRow.tenant_id == ctx.tenant_id)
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
    rows = ctx.db.execute(stmt.order_by(AuditEventRow.seq.desc()).offset(off).limit(limit + 1)).scalars().all()
    page, nxt = paginate(list(rows), off, limit)
    return ok(ctx, [audit_out(r) for r in page], nxt)
