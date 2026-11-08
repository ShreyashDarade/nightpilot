"""Phase 1.5: incidents, review queue, pages, decoys, agent identities, platform safety view and kill switch."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import defer

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, check_reauth, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.serializers import alert_summary, latest_run_statuses
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import (
    LEAN_ALERT_KEEP_SCORE,
    AgentIdentityRow,
    AgentViolationRow,
    AlertRow,
    AuditEventRow,
    DecoyRow,
    IncidentRow,
    InvestigationRunRow,
    KillSwitchRow,
    PageRow,
    TenantRow,
)
from triagepilot_api.detection import agent_tripwires as agentic
from triagepilot_api.detection.incidents import _RANK as INCIDENT_PRIORITIES
from triagepilot_api.detection.incidents import min_priority_ok
from triagepilot_api.investigations.kill_switch import engaged_for, state_dict
from triagepilot_api.investigations.runs import request_cancel
from triagepilot_api.routes.helpers import (
    MAX_LIMIT,
    Cursor,
    decode_cursor,
    get_or_404,
    idem_lookup,
    idem_store,
    idempotency_key,
    ok,
    paginate,
    request_hash,
)
from triagepilot_schemas import AlertSummary, Entity, IncidentScore, Priority

router = APIRouter(route_class=UnitOfWorkRoute, tags=["agentic"])
_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# ---------------------------------------------------------------- incidents


class IncidentSummary(BaseModel):
    id: str
    title: str
    priority: Priority
    score: float
    stage_reached: str | None
    stages_seen: list[str]
    alert_ids: list[str]
    entity_count: int
    first_seen: datetime
    last_seen: datetime
    paged: bool
    forced_by_rule: str | None = None


class ChainLink(BaseModel):
    stage: str
    alert_id: str
    technique: str | None
    entity: str | None
    at: datetime
    score_contribution: float


class IncidentEdge(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    from_: str = Field(alias="from")
    to: str
    kind: Literal["observed", "inferred", "analyst_confirmed"]
    reason: str | None = None


class ScorePoint(BaseModel):
    at: datetime
    score: float
    reason: str


class IncidentDetail(IncidentSummary):
    chain: list[ChainLink]
    entities: list[Entity]
    edges: list[IncidentEdge]
    score_history: list[ScorePoint]
    score_detail: IncidentScore | None = None


def _inc_summary(r: IncidentRow, entity_count: int | None = None) -> IncidentSummary:
    """``entity_count`` from the list query (counted in SQL) lets the list skip loading and parsing every incident's entity list: that JSON was 4 KB per incident and about 20 ms of CPU
    per 50-incident page (gate r9), only to be reduced to its length."""
    return IncidentSummary(
        id=r.id, title=r.title, priority=r.priority, score=r.score, stage_reached=r.stage_reached,  # type: ignore[arg-type]
        stages_seen=list(r.stages_seen), alert_ids=list(r.alert_ids), entity_count=len(r.entities) if entity_count is None else entity_count, first_seen=r.first_seen,
        last_seen=r.last_seen, paged=r.paged, forced_by_rule=r.forced_by_rule,
    )


@router.get("/incidents", response_model=Envelope[list[IncidentSummary]])
def list_incidents(ctx: RequestContext = Depends(current), status: str | None = None, min_priority: Priority | None = None,
                   limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: Cursor = None):
    ctx.require(Permission.INCIDENTS_READ, "incidents")
    off = decode_cursor(cursor)
    stmt = select(IncidentRow).where(IncidentRow.tenant_id == ctx.tenant_id, IncidentRow.status != "merged")
    if status:
        stmt = stmt.where(IncidentRow.status == status)
    if min_priority:  # in SQL: every incident of the tenant used to be loaded, JSON and all, and filtered in Python (cost proportional to the tenant's whole history)
        stmt = stmt.where(IncidentRow.priority.in_([p for p in INCIDENT_PRIORITIES if min_priority_ok(p, min_priority.value)]))
    rows = ctx.db.execute(  # the page only, without the heavy columns the summary never shows (score detail, edges, score history, member signatures, the entity list)
        stmt.options(defer(IncidentRow.score_detail), defer(IncidentRow.edges), defer(IncidentRow.score_history), defer(IncidentRow.entities), defer(IncidentRow.member_sigs))
        .order_by(IncidentRow.score.desc(), IncidentRow.last_seen.desc(), IncidentRow.id).offset(off).limit(limit + 1)
    ).scalars().all()
    page, nxt = paginate(list(rows), off, limit)
    # the entity COUNT of just the page's rows, taken in SQL: the entity list is ~4 KB of JSON per incident and parsing it for its length cost ~20 ms of CPU per page (gate r9)
    length = func.jsonb_array_length if ctx.db.get_bind().dialect.name == "postgresql" else func.json_array_length
    counts = dict(ctx.db.execute(select(IncidentRow.id, length(IncidentRow.entities)).where(IncidentRow.tenant_id == ctx.tenant_id, IncidentRow.id.in_([r.id for r in page]))).all()) if page else {}
    return ok(ctx, [_inc_summary(r, counts.get(r.id, 0)) for r in page], nxt)


@router.get("/incidents/{incident_id}", response_model=Envelope[IncidentDetail])
def get_incident(incident_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INCIDENTS_READ, f"incident:{incident_id}")
    r = get_or_404(ctx.db, IncidentRow, ctx, incident_id, "incident")
    if r.status == "merged" and r.merged_into:
        r = get_or_404(ctx.db, IncidentRow, ctx, r.merged_into, "incident")
    detail = IncidentScore(**r.score_detail) if r.score_detail else None
    chain = [ChainLink(stage=c.stage, alert_id=c.alert_id, technique=c.technique, entity=c.entity.value if c.entity else None,
                       at=c.at, score_contribution=c.score_contribution) for c in (detail.chain if detail else [])]
    edges = [IncidentEdge(**{"from": e["from_alert_id"], "to": e["to_alert_id"], "kind": e["kind"], "reason": e.get("reason")})
             for e in r.edges]
    return ok(ctx, IncidentDetail(
        **_inc_summary(r).model_dump(), chain=chain, entities=[Entity(**e) for e in r.entities], edges=edges,
        score_history=[ScorePoint(**p) for p in r.score_history], score_detail=detail,
    ))


class ReviewItem(AlertSummary):
    completeness: float | None = None
    missing_inputs: list[str] = []
    review_reason: str | None = None


@router.get("/review-queue", response_model=Envelope[list[ReviewItem]])
def review_queue(ctx: RequestContext = Depends(current), limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: Cursor = None):
    """Low-score + low-completeness alerts: routed to a human, never auto-suppressed (route:human_review)."""
    ctx.require(Permission.ALERTS_READ, "review-queue")
    off = decode_cursor(cursor)
    flagged = list(ctx.db.execute(  # filtered and paged IN SQL on the indexed flag (it used to load every open alert and filter in Python: cost grew with the alert count)
        select(AlertRow).options(*LEAN_ALERT_KEEP_SCORE).where(AlertRow.tenant_id == ctx.tenant_id, AlertRow.needs_review.is_(True), AlertRow.status.notin_(["closed"]))
        .order_by(AlertRow.last_seen.desc(), AlertRow.id).offset(off).limit(limit + 1)
    ).scalars())
    page, nxt = paginate(flagged, off, limit)
    items = []
    statuses = latest_run_statuses(ctx.db, ctx.tenant_id, [r.id for r in page])
    for r in page:
        s = r.score or {}
        reason = next((c for c in s.get("reason_codes", []) if c.startswith("review:")), None)
        items.append(ReviewItem(**alert_summary(r, statuses.get(r.id)).model_dump(),
                                completeness=s.get("completeness"), missing_inputs=list(s.get("missing_inputs", [])),
                                review_reason=reason))
    return ok(ctx, items, nxt)


# ---------------------------------------------------------------- pages


class PageRecord(BaseModel):
    id: str
    incident_id: str
    priority: Priority
    reason: str
    created_at: datetime
    acked_by: str | None = None
    acked_at: datetime | None = None
    ack_note: str | None = Field(default=None, description="what the person who acknowledged the page wrote (at most 1000 characters); none when they wrote nothing or the page is not acknowledged")
    sla_due_at: datetime


class AckBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str | None = Field(default=None, max_length=1000)


def _page_out(p: PageRow) -> PageRecord:
    return PageRecord(id=p.id, incident_id=p.incident_id, priority=p.priority, reason=p.reason,  # type: ignore[arg-type]
                      created_at=p.created_at, acked_by=p.acked_by, acked_at=p.acked_at, ack_note=p.ack_note, sla_due_at=p.sla_due_at)


@router.get("/pages", response_model=Envelope[list[PageRecord]])
def list_pages(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ALERTS_READ, "pages")  # staff only: the customer portal role reads incidents, not paging/decoy/identity internals
    rows = ctx.db.execute(select(PageRow).where(PageRow.tenant_id == ctx.tenant_id)
                          .order_by(PageRow.created_at.desc()).limit(200)).scalars().all()
    return ok(ctx, [_page_out(p) for p in rows])


@router.post("/pages/{page_id}/ack", response_model=Envelope[PageRecord])
def ack_page(page_id: str, request: Request, body: AckBody | None = None, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.PAGES_ACK, f"page:{page_id}")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash({"id": page_id, "note": body.note if body else None})
    cached = idem_lookup(ctx, f"page.ack:{page_id}", key, h)
    if cached is not None:
        return cached
    p = get_or_404(ctx.db, PageRow, ctx, page_id, "page", for_update=True)
    if p.acked_at is not None:
        raise ApiError("CONFLICT", "page was already acknowledged")
    p.acked_by, p.acked_at, p.ack_note = ctx.user_id, utcnow(), (body.note if body else None)
    ctx.audit("page.ack", f"page:{p.id}", {"incident_id": p.incident_id, "late": p.acked_at > p.sla_due_at})
    ctx.db.flush()
    out = _page_out(p)
    idem_store(ctx, f"page.ack:{page_id}", key, h, 200, out.model_dump(mode="json"))
    return ok(ctx, out)


# ---------------------------------------------------------------- decoys


class DecoyOut(BaseModel):
    id: str
    kind: str
    name: str
    placement: str
    status: str
    tripped_at: datetime | None = None
    tripped_by: str | None = None
    alert_id: str | None = None
    marker: str | None = Field(default=None, description="Returned ONCE, on creation: plant this fake value; never a real secret.")


class DecoyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{'kind': 'api_key', 'name': 'billing service key', 'placement': "environment of the billing agent's container"}]})
    kind: Literal["credential", "api_key", "file", "answer_key"]
    name: str = Field(min_length=1, max_length=200)
    placement: str = Field(min_length=1, max_length=400)


def _decoy_out(d: DecoyRow, marker: bool = False) -> DecoyOut:
    return DecoyOut(id=d.id, kind=d.kind, name=d.name, placement=d.placement, status=d.status, tripped_at=d.tripped_at,
                    tripped_by=d.tripped_by, alert_id=d.alert_id, marker=d.marker if marker else None)


@router.get("/decoys", response_model=Envelope[list[DecoyOut]])
def list_decoys(ctx: RequestContext = Depends(current)):
    """The tenant's decoys (planted credentials, files and tools that no legitimate process touches) with their state: armed, tripped or retired. The marker value is never listed; it is shown once, when the decoy is created."""
    ctx.require(Permission.ALERTS_READ, "decoys")  # staff only: the customer portal role reads incidents, not paging/decoy/identity internals
    rows = ctx.db.execute(select(DecoyRow).where(DecoyRow.tenant_id == ctx.tenant_id).order_by(DecoyRow.created_at.desc())).scalars().all()
    return ok(ctx, [_decoy_out(d) for d in rows])


@router.post("/decoys", response_model=Envelope[DecoyOut], status_code=201)
def create_decoy(body: DecoyCreate, request: Request, ctx: RequestContext = Depends(current)):
    """Arm a decoy. A unique marker is generated and returned ONCE in this answer (a replay of the same Idempotency-Key returns the decoy without it); anything that later presents the marker trips the decoy and raises an alert. Audited as `decoy.create`."""
    ctx.require(Permission.DECOYS_MANAGE, "decoys")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump())
    cached = idem_lookup(ctx, "decoy.create", key, h)
    if cached is not None:
        return cached
    d = DecoyRow(id=new_id("dcy"), tenant_id=ctx.tenant_id, kind=body.kind, name=body.name.strip(), placement=body.placement.strip(),
                 marker=agentic.new_marker(body.kind), status="armed", created_by=ctx.user_id, created_at=utcnow())
    ctx.db.add(d)
    ctx.db.flush()
    ctx.audit("decoy.create", f"decoy:{d.id}", {"kind": d.kind, "name": d.name, "placement": d.placement})
    # the marker is shown once; replays return the decoy without it
    idem_store(ctx, "decoy.create", key, h, 201, _decoy_out(d).model_dump(mode="json"))
    return ok(ctx, _decoy_out(d, marker=True))


@router.post("/decoys/{decoy_id}/retire", response_model=Envelope[DecoyOut])
def retire_decoy(decoy_id: str, request: Request, ctx: RequestContext = Depends(current)):
    """Retire an armed decoy. A decoy that has already tripped is evidence and cannot be retired (409), and neither can one that is already retired. Audited as `decoy.retire`."""
    ctx.require(Permission.DECOYS_MANAGE, f"decoy:{decoy_id}")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash({"id": decoy_id})
    cached = idem_lookup(ctx, f"decoy.retire:{decoy_id}", key, h)
    if cached is not None:
        return cached
    d = get_or_404(ctx.db, DecoyRow, ctx, decoy_id, "decoy", for_update=True)
    if d.status == "retired":
        raise ApiError("CONFLICT", "decoy is already retired")
    if d.status == "tripped":
        raise ApiError("CONFLICT", "a tripped decoy is evidence and cannot be retired")
    before = d.status
    d.status = "retired"
    ctx.audit("decoy.retire", f"decoy:{d.id}", {"before": before})
    ctx.db.flush()
    idem_store(ctx, f"decoy.retire:{decoy_id}", key, h, 200, _decoy_out(d).model_dump(mode="json"))
    return ok(ctx, _decoy_out(d))


# ---------------------------------------------------------------- agent identities


class AgentIdentityCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    kind: Literal["ci_token", "service_account", "ai_agent"]
    owner: str = Field(min_length=1, max_length=200)
    declared_purpose: str = Field(min_length=1, max_length=1000)
    allowed_scopes: list[str] = Field(default_factory=list, max_length=50)
    aliases: list[str] = Field(default_factory=list, max_length=20, description="Other canonical names (e.g. the IAM role ARN)")


class AgentIdentityOut(BaseModel):
    id: str
    name: str
    kind: str
    owner: str
    declared_purpose: str
    allowed_scopes: list[str]
    aliases: list[str] = []
    last_seen: datetime | None
    out_of_scope_events_24h: int
    status: Literal["ok", "violating", "suspended"]


class ScopeViolation(BaseModel):
    at: datetime
    action: str
    resource: str
    expected_scope: str
    alert_id: str | None


def _violations_24h(ctx: RequestContext, identity_id: str) -> int:
    since = utcnow() - timedelta(hours=24)
    return len(ctx.db.execute(select(AgentViolationRow.id).where(
        AgentViolationRow.tenant_id == ctx.tenant_id, AgentViolationRow.identity_id == identity_id, AgentViolationRow.at >= since)).all())


def _ident_out(ctx: RequestContext, i: AgentIdentityRow) -> AgentIdentityOut:
    n = _violations_24h(ctx, i.id)
    status = "suspended" if i.status == "suspended" else ("violating" if n else "ok")
    return AgentIdentityOut(id=i.id, name=i.name, kind=i.kind, owner=i.owner, declared_purpose=i.declared_purpose,
                            allowed_scopes=list(i.allowed_scopes), aliases=list(i.aliases), last_seen=i.last_seen, out_of_scope_events_24h=n,
                            status=status)  # type: ignore[arg-type]


@router.get("/agent-identities", response_model=Envelope[list[AgentIdentityOut]])
def list_identities(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ALERTS_READ, "agent_identities")  # staff only: the customer portal role reads incidents, not paging/decoy/identity internals
    rows = ctx.db.execute(select(AgentIdentityRow).where(AgentIdentityRow.tenant_id == ctx.tenant_id)
                          .order_by(AgentIdentityRow.name)).scalars().all()
    return ok(ctx, [_ident_out(ctx, i) for i in rows])


@router.post("/agent-identities", response_model=Envelope[AgentIdentityOut], status_code=201)
def create_identity(body: AgentIdentityCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.IDENTITIES_MANAGE, "agent_identities")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump())
    cached = idem_lookup(ctx, "agent.create", key, h)
    if cached is not None:
        return cached
    if ctx.db.execute(select(AgentIdentityRow.id).where(AgentIdentityRow.tenant_id == ctx.tenant_id,
                                                         AgentIdentityRow.name == body.name.strip())).first():
        raise ApiError("CONFLICT", "an identity with this name is already registered")
    i = AgentIdentityRow(id=new_id("agt"), tenant_id=ctx.tenant_id, name=body.name.strip(), kind=body.kind, owner=body.owner.strip(),
                         declared_purpose=body.declared_purpose.strip(), allowed_scopes=[s.strip() for s in body.allowed_scopes if s.strip()],
                         aliases=[a.strip() for a in body.aliases if a.strip()], status="ok", created_at=utcnow())
    ctx.db.add(i)
    ctx.db.flush()
    ctx.audit("agent_identity.create", f"agent_identity:{i.id}", {"kind": i.kind, "allowed_scopes": i.allowed_scopes})
    out = _ident_out(ctx, i)
    idem_store(ctx, "agent.create", key, h, 201, out.model_dump(mode="json"))
    return ok(ctx, out)


@router.get("/agent-identities/{identity_id}/violations", response_model=Envelope[list[ScopeViolation]])
def list_violations(identity_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ALERTS_READ, f"agent_identity:{identity_id}")  # staff only: the customer portal role reads incidents, not paging/decoy/identity internals
    get_or_404(ctx.db, AgentIdentityRow, ctx, identity_id, "agent identity")
    rows = ctx.db.execute(select(AgentViolationRow).where(
        AgentViolationRow.tenant_id == ctx.tenant_id, AgentViolationRow.identity_id == identity_id)
        .order_by(AgentViolationRow.at.desc()).limit(200)).scalars().all()
    return ok(ctx, [ScopeViolation(at=v.at, action=v.action, resource=v.resource, expected_scope=v.expected_scope,
                                   alert_id=v.alert_id) for v in rows])


# ---------------------------------------------------------------- platform safety view + kill switch


class SinkStatus(BaseModel):
    status: Literal["healthy", "degraded", "failing"]
    last_shipped_at: datetime | None


class PlatformAgents(BaseModel):
    active_runs: int
    denied_tool_calls_24h: int
    budget_hits_24h: int
    circuit_breaker: Literal["closed", "open"]
    egress_denials_24h: int
    external_sink: SinkStatus
    kill_switch: dict[str, Any] = {}


class KillSwitchBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Literal["all", "tenant"]
    tenant_id: str | None = None
    reason: str = Field(min_length=3, max_length=1000)


class ReleaseBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=1000)


class KillSwitchState(BaseModel):
    engaged: bool
    scope: str | None = None
    tenant_id: str | None = None
    runs_stopped: int | None = None
    engaged_by: str | None = None
    at: str | None = None
    reason: str | None = None


def _all_tenant_ids() -> list[str]:
    with system_session() as db:
        return [t for t in db.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars()]


@router.get("/platform/agents", response_model=Envelope[PlatformAgents])
def platform_agents(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.PLATFORM_OPERATE, "platform")
    ctx.db.rollback()  # end this request's transaction before opening per-tenant sessions
    since = utcnow() - timedelta(hours=24)
    recent = utcnow() - timedelta(minutes=10)
    active = denied = budget = egress = denied_recent = 0
    for tid in _all_tenant_ids():
        with tenant_session(tid) as db:
            active += len(db.execute(select(InvestigationRunRow.id).where(
                InvestigationRunRow.tenant_id == tid, InvestigationRunRow.status.in_(["queued", "running"]))).all())
            evs = db.execute(select(AuditEventRow.action, AuditEventRow.timestamp, AuditEventRow.details).where(
                AuditEventRow.tenant_id == tid, AuditEventRow.timestamp >= since,
                AuditEventRow.action.in_(["investigation.tool_denied", "investigation.security_event"]))).all()
            for action, ts, details in evs:
                typ = str((details or {}).get("type", ""))
                if action == "investigation.tool_denied":
                    denied += 1
                    denied_recent += int(ts >= recent)
                elif "budget" in typ:
                    budget += 1
                elif "egress" in typ:
                    egress += 1
    with system_session() as db:
        ks = engaged_for(db, ctx.tenant_id)
    return ok(ctx, PlatformAgents(
        active_runs=active, denied_tool_calls_24h=denied, budget_hits_24h=budget,
        circuit_breaker="open" if denied_recent >= 20 else "closed", egress_denials_24h=egress,
        external_sink=SinkStatus(status="degraded", last_shipped_at=None),  # no external sink configured in this build
        kill_switch=state_dict(ks),
    ))


@router.post("/platform/kill-switch", response_model=Envelope[KillSwitchState])
def engage_kill_switch(body: KillSwitchBody, request: Request, ctx: RequestContext = Depends(current)):
    if body.scope == "all":
        ctx.require(Permission.PLATFORM_OPERATE, "kill_switch:all")
        scope_tenants = None  # every tenant
        target: str | None = None
    else:
        ctx.require(Permission.KILL_SWITCH_TENANT, "kill_switch:tenant")
        # tenant admins act on their own tenant only (from the token); only platform operators may name another
        target = body.tenant_id if (ctx.is_platform and body.tenant_id) else ctx.tenant_id
        if target != ctx.tenant_id and target not in _all_tenant_ids():
            raise ApiError("TENANT_SCOPE_INVALID", "unknown tenant")
        scope_tenants = [target]
    check_reauth(ctx, request, required=True, resource=f"kill_switch:{body.scope}")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump())
    cached = idem_lookup(ctx, "killswitch.engage", key, h)
    if cached is not None:
        return cached
    now = utcnow()
    row = KillSwitchRow(scope=body.scope, tenant_id=target, engaged=True, reason=body.reason.strip(), engaged_by=ctx.user_id,
                        engaged_at=now, runs_stopped=0)
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("killswitch.engage", f"kill_switch:{body.scope}", {"tenant_id": target, "reason": body.reason[:200]})
    ctx.db.commit()  # the switch is now in force; new runs are refused from here on
    stopped = 0
    for tid in (scope_tenants or _all_tenant_ids()):
        if tid == ctx.tenant_id:
            stopped += _stop_runs(ctx.db, tid, ctx.user_id, ctx.request_id)
            ctx.db.commit()
        else:
            with tenant_session(tid) as db:
                stopped += _stop_runs(db, tid, ctx.user_id, ctx.request_id)
    row = ctx.db.get(KillSwitchRow, row.id)
    assert row is not None
    row.runs_stopped = stopped
    ctx.audit("killswitch.runs_stopped", f"kill_switch:{body.scope}", {"runs_stopped": stopped})
    ctx.db.flush()
    out = KillSwitchState(**state_dict(row))
    idem_store(ctx, "killswitch.engage", key, h, 200, out.model_dump(mode="json"))
    return ok(ctx, out)


def _stop_runs(db, tenant_id: str, actor: str, request_id: str) -> int:  # noqa: ANN001
    runs = db.execute(select(InvestigationRunRow).where(
        InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.status.in_(["queued", "running"])).with_for_update()).scalars().all()
    from triagepilot_api.trust import audit

    for r in runs:
        request_cancel(db, r)
        audit.record(db, tenant_id=tenant_id, actor=actor, action="investigation.cancel", resource=f"run:{r.id}",
                     correlation_id=request_id, details={"reason": "kill_switch"})
    return len(runs)


@router.post("/platform/kill-switch/release", response_model=Envelope[KillSwitchState])
def release_kill_switch(body: ReleaseBody, request: Request, ctx: RequestContext = Depends(current)):
    if not (ctx.is_platform or Permission.KILL_SWITCH_TENANT in ctx.permissions):
        ctx.require(Permission.KILL_SWITCH_TENANT, "kill_switch:release")
    check_reauth(ctx, request, required=True, resource="kill_switch:release")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump())
    cached = idem_lookup(ctx, "killswitch.release", key, h)
    if cached is not None:
        return cached
    rows = ctx.db.execute(select(KillSwitchRow).where(KillSwitchRow.engaged.is_(True)).with_for_update()).scalars().all()
    now = utcnow()
    released = 0
    for r in rows:
        mine = r.scope == "tenant" and r.tenant_id == ctx.tenant_id
        if ctx.is_platform or mine:  # a tenant admin can only release their own tenant's switch, never a platform-wide one
            r.engaged, r.released_by, r.released_at, r.release_reason = False, ctx.user_id, now, body.reason.strip()
            released += 1
    ctx.audit("killswitch.release", "kill_switch", {"released": released, "reason": body.reason[:200]})
    ctx.db.flush()
    still = engaged_for(ctx.db, ctx.tenant_id)
    out = KillSwitchState(**state_dict(still))
    idem_store(ctx, "killswitch.release", key, h, 200, out.model_dump(mode="json"))
    return ok(ctx, out)


_ = (not_found, AlertRow)
