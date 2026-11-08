"""Threat hunting: ad-hoc runs, saved + versioned hunts, executions history/export, AI suggestions (FR-018)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import or_, select

from triagepilot.authz import Permission
from triagepilot.telemetry import canonical_json, new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope, ErrorEnvelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.core.serializers import alert_summary, event_out
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import AlertRow, HuntExecutionRow, HuntRow, HuntVersionRow, NormalizedEventRow
from triagepilot_api.detection import hunting
from triagepilot_api.investigations import ai_plane, ai_service
from triagepilot_api.routes.helpers import idem_lookup, idem_store, idempotency_key, ok, request_hash
from triagepilot_schemas import (
    AlertSummary,
    HuntExecution,
    HuntParam,
    HuntQuery,
    HuntResult,
    HuntSuggestion,
    NormalizedEvent,
    SavedHunt,
)

router = APIRouter(route_class=UnitOfWorkRoute, tags=["hunting"])


class HuntCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    query: HuntQuery
    window_relative: str | None = None
    params: list[HuntParam] = Field(default_factory=list, max_length=20)
    techniques: list[str] = Field(default_factory=list, max_length=30)
    shared: StrictBool = True


class ExecuteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    params: dict[str, str] = Field(default_factory=dict)
    version: int | None = Field(default=None, description="Optional: run an older saved version (default: latest).")


class VersionInfo(BaseModel):
    version: int
    updated_at: datetime
    updated_by: str


class SavedHuntDetail(SavedHunt):
    versions: list[VersionInfo] = []


def _validate_spec(body: HuntCreate) -> None:
    if body.window_relative:
        hunting.parse_relative(body.window_relative)
    else:
        hunting.validate_window(body.query)
    declared = {p.name for p in body.params}
    undeclared = hunting.referenced_params(body.query) - declared
    if undeclared:
        raise ApiError("VALIDATION_ERROR", f"parameters used but not declared: {sorted(undeclared)}")


def _hunt_out(h: HuntRow, v: HuntVersionRow) -> SavedHunt:
    return SavedHunt(
        id=h.id, tenant_id=h.tenant_id, name=v.name, description=v.description, query=HuntQuery(**v.query),
        window_relative=v.window_relative, params=[HuntParam(**p) for p in v.params], techniques=list(v.techniques),
        version=v.version, created_by=h.created_by, updated_at=v.updated_at, shared=h.shared,
    )


def _visible(ctx: RequestContext, h: HuntRow) -> bool:
    return h.shared or h.created_by == ctx.user_id


def _load(ctx: RequestContext, hunt_id: str, version: int | None = None) -> tuple[HuntRow, HuntVersionRow]:
    h = ctx.db.execute(select(HuntRow).where(HuntRow.tenant_id == ctx.tenant_id, HuntRow.id == hunt_id)).scalar_one_or_none()
    if h is None or not _visible(ctx, h):
        raise not_found("hunt")
    v = ctx.db.execute(select(HuntVersionRow).where(
        HuntVersionRow.tenant_id == ctx.tenant_id, HuntVersionRow.hunt_id == h.id,
        HuntVersionRow.version == (version or h.current_version))).scalar_one_or_none()
    if v is None:
        raise not_found("hunt version")
    return h, v


def _add_version(ctx: RequestContext, h: HuntRow, body: HuntCreate, version: int) -> HuntVersionRow:
    v = HuntVersionRow(
        tenant_id=ctx.tenant_id, hunt_id=h.id, version=version, name=body.name.strip(), description=body.description,
        query=body.query.model_dump(mode="json"), window_relative=body.window_relative,
        params=[p.model_dump() for p in body.params], techniques=[t.upper() for t in body.techniques],
        updated_by=ctx.user_id, updated_at=utcnow(),
    )
    ctx.db.add(v)
    ctx.db.flush()
    return v


def _run(ctx: RequestContext, query: HuntQuery, *, hunt_id: str | None = None, hunt_version: int | None = None,
         params: dict[str, str] | None = None) -> HuntResult:
    outcome = hunting.execute_query(ctx.db, ctx.tenant_id, query)
    row = hunting.record_execution(ctx.db, tenant_id=ctx.tenant_id, user_id=ctx.user_id, query=query, outcome=outcome,
                                   hunt_id=hunt_id, hunt_version=hunt_version)
    ctx.audit("hunt.execute" if hunt_id else "hunt.run", f"hunt_execution:{row.id}", {
        "hunt_id": hunt_id, "hunt_version": hunt_version, "fingerprint": row.query_fingerprint, "total": row.total,
        "truncated": row.truncated, "rows_scanned": row.rows_scanned, "resolved_params": params or {}})
    return hunting.result_out(ctx.db, row)


# ------------------------------------------------------------------ ad hoc + executions (declared before /hunts/{id})


HUNT_TOO_BROAD_RESPONSE: dict[int | str, dict[str, Any]] = {422: {
    "model": ErrorEnvelope,
    "description": ("Validation error (details carry the location and message of each problem), or code HUNT_TOO_BROAD: the hunt is valid but could not finish within its 10 s scan budget, "
                    "typically because a filter matches few events in a large tenant. Narrow the time window or add an event type or source filter; repeating the same request fails the same way"),
    "content": {"application/json": {"examples": {"too_broad": {"summary": "HUNT_TOO_BROAD", "value": {
        "error": {"code": "HUNT_TOO_BROAD", "message": hunting.TOO_SLOW, "details": []}, "meta": {"request_id": "req_01JEXAMPLE"}}}}}}}}


@router.post("/hunts/run", response_model=Envelope[HuntResult], dependencies=[Depends(limit("search"))], responses=HUNT_TOO_BROAD_RESPONSE)
def run_hunt(body: HuntQuery, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.HUNTS_RUN, "hunts")
    hunting.validate_window(body)
    if hunting.referenced_params(body):
        raise ApiError("VALIDATION_ERROR", "ad-hoc hunts cannot contain {{parameters}}; save the hunt and execute it with params")
    return ok(ctx, _run(ctx, body))


class EventLookup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_event_ids: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(min_length=1, max_length=500)


@router.post("/events/lookup", response_model=Envelope[list[NormalizedEvent]], dependencies=[Depends(limit("search"))])
def lookup_events(body: EventLookup, ctx: RequestContext = Depends(current)):
    """The normalized events of the caller's tenant that came from the given raw events (up to 500 ids per call), in event-time order: the matched event itself and any rule finding that points
    at it. An id of another tenant, or an unknown one, simply returns nothing. This is how a findings list is joined back to the stored events at any scale, without a time window or a page cap."""
    ctx.require(Permission.HUNTS_RUN, "events")
    rows = ctx.db.execute(select(NormalizedEventRow).where(NormalizedEventRow.tenant_id == ctx.tenant_id, NormalizedEventRow.raw_event_id.in_(set(body.raw_event_ids)))
                          .order_by(NormalizedEventRow.event_time, NormalizedEventRow.id)).scalars().all()
    return ok(ctx, [event_out(r) for r in rows])


@router.get("/hunts/suggestions", response_model=Envelope[list[HuntSuggestion]])
def suggestions(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.HUNTS_READ, "hunts")
    since = utcnow() - timedelta(days=7)
    rows = ctx.db.execute(select(AlertRow).where(AlertRow.tenant_id == ctx.tenant_id, AlertRow.last_seen >= since)
                          .order_by(AlertRow.risk_score.desc()).limit(40)).scalars().all()
    try:
        gw = ai_service.gateway_for(ctx.tenant_id, "hunt_ranking", ctx.db)  # the tenant's own settings and key
    except Exception:  # noqa: BLE001 - a settings/gateway problem must never break suggestions
        gw = None
    ctx.db.rollback()  # no transaction held while the (possibly model-backed) suggester runs
    techniques: dict[str, int] = {}
    for a in rows:
        for t in a.attack_techniques:
            techniques[t] = techniques.get(t, 0) + 1
    recent = [alert_summary(a) for a in rows[:20]]
    ordered = [t for t, _ in sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0]))][:10]
    usage: list[Any] = []
    try:
        out, usage = ai_plane.get_hunt_suggester_detailed()(
            ordered, recent, gateway=gw, policy=gw.run_policy if gw is not None else "deterministic")
    except Exception:  # noqa: BLE001 - suggestions are best effort; fall back to deterministic templates
        out = ai_plane.fallback_suggest(ordered, recent)
    if usage:  # metered like every other model call; a separate short write (this GET's session is read-only)
        try:
            with tenant_session(ctx.tenant_id) as wdb:
                ai_service.record_usage(wdb, ctx.tenant_id, "hunt_ranking", list(usage), ref=ctx.request_id,
                                        settings_version=gw.selection.settings_version if gw is not None and gw.selection else None)
        except Exception:  # noqa: BLE001 - metering must not break the response
            pass
    safe = []
    for s in out[:12]:  # proposals only: clamp to the same bounds as any hunt and never execute
        try:
            hunting.validate_window(s.query)
            safe.append(s)
        except ApiError:
            continue
    return ok(ctx, safe)


@router.get("/hunts/executions", response_model=Envelope[list[HuntExecution]])
def list_executions(ctx: RequestContext = Depends(current), hunt_id: str | None = None, limit: int = Query(50, ge=1, le=200)):
    ctx.require(Permission.HUNTS_READ, "hunt_executions")
    stmt = select(HuntExecutionRow).where(HuntExecutionRow.tenant_id == ctx.tenant_id)
    if hunt_id:
        stmt = stmt.where(HuntExecutionRow.hunt_id == hunt_id)
    rows = ctx.db.execute(stmt.order_by(HuntExecutionRow.executed_at.desc(), HuntExecutionRow.id).limit(limit)).scalars().all()
    return ok(ctx, [hunting.execution_out(r) for r in rows])


def _execution(ctx: RequestContext, exec_id: str) -> HuntExecutionRow:
    r = ctx.db.execute(select(HuntExecutionRow).where(HuntExecutionRow.tenant_id == ctx.tenant_id,
                                                      HuntExecutionRow.id == exec_id)).scalar_one_or_none()
    if r is None:
        raise not_found("hunt execution")
    return r


@router.get("/hunts/executions/{exec_id}", response_model=Envelope[HuntResult])
def get_execution(exec_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.HUNTS_READ, f"hunt_execution:{exec_id}")
    return ok(ctx, hunting.result_out(ctx.db, _execution(ctx, exec_id)))  # stored ids re-read; the query is never re-run


@router.get("/hunts/executions/{exec_id}/export", dependencies=[Depends(limit("export"))])
def export_execution(exec_id: str, ctx: RequestContext = Depends(current)) -> dict[str, Any]:
    ctx.require(Permission.HUNTS_READ, f"hunt_execution:{exec_id}")
    r = _execution(ctx, exec_id)
    ex = hunting.execution_out(r, ctx.db)
    hashes = hunting.event_hashes(ctx.db, ctx.tenant_id, list(r.event_ids))
    events = hunting.read_events(ctx.db, ctx.tenant_id, list(r.event_ids))
    items = [{"event_id": e.id, "event_time": e.event_time.isoformat().replace("+00:00", "Z"), "event_type": e.event_type,
              "source": e.source, "title": e.title, "content_sha256": hashes.get(e.id) or hashlib.sha256(canonical_json(e.model_dump(mode="json")).encode()).hexdigest()}
             for e in events]
    manifest = {"events_sha256": hashlib.sha256(canonical_json(items).encode()).hexdigest(), "event_count": len(items),
                "query_sha256": r.query_fingerprint}
    bundle = {
        "bundle_version": "1.0", "tenant_id": ctx.tenant_id, "exported_by": ctx.user_id, "exported_at": utcnow().isoformat().replace("+00:00", "Z"),
        "execution": ex.model_dump(mode="json"), "resolved_query": ex.query.model_dump(mode="json"),
        "window": {"from": ex.query.window_from.isoformat(), "to": ex.query.window_to.isoformat()},
        "query_fingerprint": r.query_fingerprint, "events": items, "manifest": manifest,
        "manifest_sha256": hashlib.sha256(canonical_json(manifest).encode()).hexdigest(),
        "note": "Stored result set: event ids re-read from the stored execution; the query was not re-run.",
    }
    ctx.audit("hunt.export", f"hunt_execution:{r.id}", {"events": len(items), "manifest_sha256": bundle["manifest_sha256"]})
    return ok(ctx, bundle)


# ------------------------------------------------------------------ saved hunts


@router.get("/hunts", response_model=Envelope[list[SavedHunt]])
def list_hunts(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.HUNTS_READ, "hunts")
    hunts = ctx.db.execute(select(HuntRow).where(
        HuntRow.tenant_id == ctx.tenant_id, or_(HuntRow.shared.is_(True), HuntRow.created_by == ctx.user_id)
    ).order_by(HuntRow.created_at.desc())).scalars().all()
    out = []
    for h in hunts:
        v = ctx.db.execute(select(HuntVersionRow).where(HuntVersionRow.tenant_id == ctx.tenant_id, HuntVersionRow.hunt_id == h.id,
                                                        HuntVersionRow.version == h.current_version)).scalar_one()
        out.append(_hunt_out(h, v))
    return ok(ctx, out)


@router.post("/hunts", response_model=Envelope[SavedHunt], status_code=201)
def create_hunt(body: HuntCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.HUNTS_WRITE, "hunts")
    key = idempotency_key(request)
    assert key is not None
    h_ = request_hash(body.model_dump(mode="json"))
    cached = idem_lookup(ctx, "hunt.create", key, h_)
    if cached is not None:
        return cached
    _validate_spec(body)
    h = HuntRow(id=new_id("hunt"), tenant_id=ctx.tenant_id, name=body.name.strip(), shared=body.shared, created_by=ctx.user_id,
                created_at=utcnow(), current_version=1)
    ctx.db.add(h)
    ctx.db.flush()
    v = _add_version(ctx, h, body, 1)
    ctx.audit("hunt.create", f"hunt:{h.id}", {"name": h.name, "version": 1, "shared": h.shared})
    idem_store(ctx, "hunt.create", key, h_, 201, _hunt_out(h, v).model_dump(mode="json"))
    return ok(ctx, _hunt_out(h, v))


@router.get("/hunts/{hunt_id}", response_model=Envelope[SavedHuntDetail])
def get_hunt(hunt_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.HUNTS_READ, f"hunt:{hunt_id}")
    h, v = _load(ctx, hunt_id)
    versions = ctx.db.execute(select(HuntVersionRow).where(
        HuntVersionRow.tenant_id == ctx.tenant_id, HuntVersionRow.hunt_id == h.id).order_by(HuntVersionRow.version.desc())).scalars().all()
    return ok(ctx, SavedHuntDetail(**_hunt_out(h, v).model_dump(),
                                   versions=[VersionInfo(version=x.version, updated_at=x.updated_at, updated_by=x.updated_by) for x in versions]))


@router.post("/hunts/{hunt_id}/versions", response_model=Envelope[SavedHunt], status_code=201)
def new_version(hunt_id: str, body: HuntCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.HUNTS_WRITE, f"hunt:{hunt_id}")
    key = idempotency_key(request)
    assert key is not None
    scope = f"hunt.version:{hunt_id}"
    h_ = request_hash(body.model_dump(mode="json"))
    cached = idem_lookup(ctx, scope, key, h_)
    if cached is not None:
        return cached  # a retried save must not mint a second version
    h = ctx.db.execute(select(HuntRow).where(HuntRow.tenant_id == ctx.tenant_id, HuntRow.id == hunt_id).with_for_update()).scalar_one_or_none()
    if h is None or not _visible(ctx, h):
        raise not_found("hunt")
    _validate_spec(body)
    h.current_version += 1  # old versions are immutable and stay executable
    h.name, h.shared = body.name.strip(), body.shared
    v = _add_version(ctx, h, body, h.current_version)
    ctx.audit("hunt.version", f"hunt:{h.id}", {"version": v.version})
    idem_store(ctx, scope, key, h_, 201, _hunt_out(h, v).model_dump(mode="json"))
    return ok(ctx, _hunt_out(h, v))


@router.post("/hunts/{hunt_id}/execute", response_model=Envelope[HuntResult], dependencies=[Depends(limit("search"))], responses=HUNT_TOO_BROAD_RESPONSE)
def execute_hunt(hunt_id: str, body: ExecuteBody | None = None, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.HUNTS_RUN, f"hunt:{hunt_id}")
    body = body or ExecuteBody()
    h, v = _load(ctx, hunt_id, body.version)
    saved = _hunt_out(h, v)
    params = {p.name: p.default for p in saved.params if p.default is not None}
    params.update(body.params)
    unknown = set(body.params) - {p.name for p in saved.params}
    if unknown:
        raise ApiError("VALIDATION_ERROR", f"unknown parameters: {sorted(unknown)}")
    missing = [p.name for p in saved.params if not (params.get(p.name) or "").strip()]
    if missing:  # no default and no value: never run a broadened query silently
        raise ApiError("VALIDATION_ERROR", f"missing value for parameter(s): {', '.join(missing)}",
                       [{"param": n, "problem": "no default and no value supplied"} for n in missing])
    resolved = hunting.resolve_query(saved.query, params, saved.window_relative, utcnow())
    return ok(ctx, _run(ctx, resolved, hunt_id=h.id, hunt_version=v.version, params=params))


_ = (AlertSummary, alert_summary)
