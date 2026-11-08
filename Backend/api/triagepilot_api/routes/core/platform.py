from __future__ import annotations

import os
from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select, text

from triagepilot.authz import Permission
from triagepilot.telemetry import utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core import latency as perf
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.runtime_services import queue
from triagepilot_api.core.serializers import audit_out
from triagepilot_api.db.models import (
    LEAN_RUN,
    ActionRequestRow,
    AlertRow,
    AuditChainRow,
    AuditEventRow,
    CaseRow,
    ConnectorRow,
    InvestigationRunRow,
)
from triagepilot_api.detection.search_index import searcher
from triagepilot_api.investigations import ai_service
from triagepilot_api.investigations.kill_switch import engaged_for, state_dict
from triagepilot_api.routes.helpers import (
    MAX_LIMIT,
    Cursor,
    QueryFrom,
    QueryTime,
    decode_cursor,
    ok,
    paginate,
)
from triagepilot_api.trust.audit import with_chain
from triagepilot_schemas import AuditEvent, Overview, Priority, TrendPoint

router = APIRouter(route_class=UnitOfWorkRoute, tags=["platform"])
_OVERVIEW_DEPS = ("alerts", "investigation_runs", "action_requests", "cases", "connectors", "ai_settings", "ai_provider_keys", "kill_switches")
_WINDOWS = {"1h": 1, "6h": 6, "24h": 24, "7d": 168, "30d": 720}


def tenant_model_gateway(db: Any, tenant_id: str) -> dict[str, Any]:
    """Resolved provider per purpose for THIS tenant (its AI settings + key presence). No key material is ever included."""
    return ai_service.health_for_tenant(db, tenant_id)


def model_gateway_status() -> dict[str, Any]:
    """Process-level gateway state from the environment (dev fallback only). No key material is ever included."""
    try:
        from triagepilot.investigations import get_default_gateway  # type: ignore[import-not-found]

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
def overview(ctx: RequestContext = Depends(current), window: Literal["1h", "6h", "24h", "7d", "30d"] = "24h"):
    ctx.require(Permission.OVERVIEW_READ, "overview")
    if window not in _WINDOWS:
        raise ApiError("VALIDATION_ERROR", f"window must be one of {sorted(_WINDOWS)}")
    return ok(ctx, perf.cached(ctx.tenant_id, f"overview:{window}", _OVERVIEW_DEPS, 10.0,
                               lambda: _build_overview(ctx.db, ctx.tenant_id, window)))


def _build_overview(db: Any, tid: str, window: str) -> Overview:
    now = utcnow()
    hours = _WINDOWS[window]
    since = now - timedelta(hours=hours)
    open_alerts = db.execute(
        select(AlertRow.priority, func.count()).where(AlertRow.tenant_id == tid, AlertRow.status.notin_(["closed", "suppressed"]))
        .group_by(AlertRow.priority)
    ).all()
    by_prio = {p: 0 for p in Priority}
    for prio, n in open_alerts:
        by_prio[Priority(prio)] = int(n)
    firsts = db.execute(select(AlertRow.first_seen).where(AlertRow.tenant_id == tid, AlertRow.first_seen >= since)).scalars().all()
    step = timedelta(hours=1 if hours <= 48 else 24)
    buckets: Counter[datetime] = Counter()
    start = since.replace(minute=0, second=0, microsecond=0)
    for f in firsts:
        buckets[start + ((f - start) // step) * step] += 1
    trend, t = [], start
    while t <= now:
        trend.append(TrendPoint(t=t, value=float(buckets.get(t, 0))))
        t += step
    runs = db.execute(select(InvestigationRunRow).options(*LEAN_RUN).where(InvestigationRunRow.tenant_id == tid, InvestigationRunRow.created_at >= since)).scalars().all()
    running = db.execute(select(func.count()).select_from(InvestigationRunRow).where(
        InvestigationRunRow.tenant_id == tid, InvestigationRunRow.status.in_(["queued", "running"]))).scalar_one()
    day = now - timedelta(hours=24)
    completed = sum(1 for r in runs if r.status in {"completed", "degraded", "needs_review"} and r.finished_at and r.finished_at >= day)
    triage = [(r.started_at - r.created_at).total_seconds() for r in runs if r.started_at]
    pending = [a for a in db.execute(select(ActionRequestRow).where(
        ActionRequestRow.tenant_id == tid, ActionRequestRow.status == "pending_approval")).scalars() if a.expires_at > now]
    open_cases = db.execute(select(func.count()).select_from(CaseRow).where(
        CaseRow.tenant_id == tid, CaseRow.status.notin_(["resolved", "closed"]))).scalar_one()
    breaches = db.execute(select(func.count()).select_from(CaseRow).where(
        CaseRow.tenant_id == tid, CaseRow.status.notin_(["resolved", "closed"]), CaseRow.sla_due_at < now)).scalar_one()
    conns = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tid)).scalars().all()
    techs: Counter[str] = Counter()
    for (tl,) in db.execute(select(AlertRow.attack_techniques).where(AlertRow.tenant_id == tid, AlertRow.last_seen >= since)):
        techs.update(tl)
    usage = [u for r in runs if r.created_at >= day for u in r.usage]
    lat = sorted(int(u.get("latency_ms", 0)) for u in usage)
    mg = tenant_model_gateway(db, tid)
    return Overview(
        window=window, open_alerts_by_priority=by_prio, alerts_trend=trend,
        mean_time_to_triage_s=(sum(triage) / len(triage)) if triage else None,
        investigations_running=int(running), investigations_completed_24h=completed, pending_approvals=len(pending),
        open_cases=int(open_cases), sla_breaches=int(breaches),
        connector_health=[{"connector_id": c.id, "name": c.name, "status": "paused" if c.paused else c.health.get("status", "healthy")} for c in conns],
        model_health={**mg, "p95_latency_ms": lat[int(0.95 * (len(lat) - 1))] if lat else None,
                      "spend_24h_usd": round(sum(float(u["cost_usd"]) for u in usage if u.get("cost_usd") is not None), 4),
                      "unmetered_calls_24h": sum(1 for u in usage if u.get("cost_usd") is None and u.get("provider") not in ("deterministic", "stub"))},
        top_techniques=[{"technique": k, "count": v} for k, v in techs.most_common(8)],
    )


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
        search=("ok" if ctx.db.get_bind().dialect.name == "postgresql" else "basic") if searcher().inline else searcher().state(),
        model_gateway=tenant_model_gateway(ctx.db, ctx.tenant_id), kill_switch=state_dict(engaged_for(ctx.db, ctx.tenant_id)),
    ))


@router.get("/audit-events", response_model=Envelope[list[AuditEvent]])
def audit_events(
    ctx: RequestContext = Depends(current), actor: str | None = None, resource: str | None = None,
    action: str | None = None, from_: QueryFrom = None, to: QueryTime = None,
    limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: Cursor = None,
):
    ctx.require(Permission.AUDIT_READ, "audit")
    off = decode_cursor(cursor)
    stmt = with_chain(select(AuditEventRow).where(AuditEventRow.tenant_id == ctx.tenant_id))  # (event, pos, prev_hash, hash): the link is None while the event is still unchained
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
    # newest first IN CHAIN ORDER (so the page reads as the chain does: each event's prev_hash is the next row's hash); events the chainer has not linked yet come first, by seq
    rows = ctx.db.execute(stmt.order_by(AuditChainRow.pos.desc().nulls_first(), AuditEventRow.seq.desc()).offset(off).limit(limit + 1)).all()
    page, nxt = paginate(list(rows), off, limit)
    return ok(ctx, [audit_out(r, prev_hash, hash_) for r, _pos, prev_hash, hash_ in page], nxt)
