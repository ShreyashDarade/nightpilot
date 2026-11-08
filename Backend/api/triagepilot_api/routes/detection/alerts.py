from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.core.serializers import (
    alert_detail,
    alert_summary,
    event_out,
    evidence_out,
    latest_run_statuses,
)
from triagepilot_api.db.models import LEAN_ALERT, AlertRow, EvidenceRow, NormalizedEventRow, RawEventRow
from triagepilot_api.detection.incidents import close_resolved_incidents
from triagepilot_api.detection.search_index import searcher
from triagepilot_api.routes.helpers import (
    MAX_LIMIT,
    Cursor,
    QueryFrom,
    QueryTime,
    decode_cursor,
    get_or_404,
    ok,
    paginate,
    require_member,
)
from triagepilot_schemas import AlertDetail, AlertStatus, AlertSummary, Evidence, NormalizedEvent, Priority

router = APIRouter(route_class=UnitOfWorkRoute, tags=["alerts"])


class PriorityOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")
    priority: Priority
    reason_code: str


class AlertPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: AlertStatus | None = None
    owner_id: str | None = None
    priority_override: PriorityOverride | None = None


def _like(v: str) -> str:
    return "%" + v.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@router.get("/alerts", response_model=Envelope[list[AlertSummary]], dependencies=[Depends(limit("search"))])
def list_alerts(
    ctx: RequestContext = Depends(current),
    status: AlertStatus | None = None,
    priority: Priority | None = None,
    source: str | None = None,
    asset: str | None = None,
    owner: str | None = None,
    technique: str | None = None,
    q: str | None = Query(None, max_length=200),
    from_: QueryFrom = None,
    to: QueryTime = None,
    case_id: str | None = None,
    detection_source: Literal["siem", "triagepilot_rule", "triagepilot_detector"] | None = None,
    limit: int = Query(50, ge=1, le=MAX_LIMIT),
    cursor: Cursor = None,
):
    ctx.require(Permission.ALERTS_READ, "alerts")
    off = decode_cursor(cursor)
    stmt = select(AlertRow).where(AlertRow.tenant_id == ctx.tenant_id)
    if status:
        stmt = stmt.where(AlertRow.status == status.value)
    if priority:
        stmt = stmt.where(AlertRow.priority == priority.value)
    if source:
        stmt = stmt.where(AlertRow.source == source)
    if owner:
        stmt = stmt.where(AlertRow.owner_id == owner)
    if case_id:
        stmt = stmt.where(AlertRow.case_id == case_id)
    if detection_source:  # triagepilot_rule: raised by one of the tenant's own production rules; siem: raised by the source (an alert without a rule reference)
        kind = AlertRow.detection["kind"].as_string()
        stmt = stmt.where(kind == "sigma" if detection_source == "triagepilot_rule" else kind == "detector" if detection_source == "triagepilot_detector" else kind.is_(None))
    terms =[t for t in (asset, technique, q) if t]
    ids = searcher().match_ids(ctx.tenant_id, "alert", terms, since=from_, until=to) if terms else None
    if ids is not None:  # answered by the search backend (Elasticsearch); the database still orders, pages and filters the rest
        stmt = stmt.where(AlertRow.id.in_(ids))
    else:
        for term in terms:
            stmt = stmt.where(AlertRow.search_text.like(_like(term), escape="\\"))
    if from_:
        stmt = stmt.where(AlertRow.last_seen >= from_)
    if to:
        stmt = stmt.where(AlertRow.last_seen <= to)
    rows = ctx.db.execute(
        stmt.options(*LEAN_ALERT).order_by(AlertRow.risk_score.desc(), AlertRow.last_seen.desc(), AlertRow.id.desc()).offset(off).limit(limit + 1)
    ).scalars().all()
    page, nxt = paginate(list(rows), off, limit)
    statuses = latest_run_statuses(ctx.db, ctx.tenant_id, [r.id for r in page])
    return ok(ctx, [alert_summary(r, statuses.get(r.id)) for r in page], nxt)


class ScoreDiff(BaseModel):
    field: str
    recorded: Any = None
    recomputed: Any = None


class ScoreReproduction(BaseModel):
    match: bool  # the recomputed score equals the recorded one in every field except the timestamp
    policy_version: str
    policy_known: bool
    inputs_source: str  # "recorded": the asset/intel context stored with the score; "reconstructed": looked up now (older score: it may differ for that reason alone)
    events_used: int
    events_at_scoring: int | None = None
    diff: list[ScoreDiff] = []
    notes: list[str] = []
    recorded: dict[str, Any]
    recomputed: dict[str, Any] | None = None


@router.get("/alerts/{alert_id}/score/reproduce", response_model=Envelope[ScoreReproduction])
def reproduce_score(alert_id: str, ctx: RequestContext = Depends(current)):
    """FR-007: recompute the alert's score from its recorded inputs and the recorded policy version, and say whether it comes out the same. Nothing is changed."""
    ctx.require(Permission.ALERTS_READ, f"alert:{alert_id}")
    from triagepilot.risk_engine import get_policy
    from triagepilot.risk_engine import score as risk_score
    from triagepilot_api.core.runtime_services import enrichment
    from triagepilot_api.intake.pipeline import MAX_REBUILD_EVENTS, score_context
    from triagepilot_schemas import Entity, IntelObservation, ScoreInputs, ScoreResult

    alert = get_or_404(ctx.db, AlertRow, ctx, alert_id, "alert")
    if not alert.score:
        raise ApiError("CONFLICT", "this alert has not been scored yet")
    recorded = ScoreResult(**alert.score)
    notes: list[str] = []
    try:
        policy = get_policy(recorded.policy_version)
        known = True
    except KeyError:
        return ok(ctx, ScoreReproduction(match=False, policy_version=recorded.policy_version, policy_known=False, inputs_source="none", events_used=0,
                                         notes=["the recorded policy version is not known to this build: the score cannot be recomputed here"], recorded=alert.score))
    rows = ctx.db.execute(select(NormalizedEventRow).where(NormalizedEventRow.tenant_id == ctx.tenant_id, NormalizedEventRow.alert_id == alert.id)
                          .order_by(NormalizedEventRow.event_time).limit(MAX_REBUILD_EVENTS)).scalars().all()
    events = [event_out(e) for e in rows]
    saved = alert.score_inputs
    if saved:
        assets = [Entity(**e) for e in saved.get("asset_context", [])]
        intel = [IntelObservation(**i) for i in saved.get("intel_matches", [])]
        source, at_scoring = "recorded", saved.get("occurrence_count")
        if at_scoring is not None and at_scoring != alert.occurrence_count:
            notes.append(f"the alert had {at_scoring} occurrence(s) when it was scored and has {alert.occurrence_count} now")
    else:
        assets, intel = score_context(ctx.db, enrichment(), alert)  # (the reproduce endpoint replays the STORED inputs; this is the live-context comparison)
        source, at_scoring = "reconstructed", None
        notes.append("this score predates stored inputs: asset criticality and intel were looked up again, so a difference may come from those changing, not from the engine")
    if len(events) >= MAX_REBUILD_EVENTS:
        notes.append(f"only the first {MAX_REBUILD_EVENTS} events are re-read")
    fresh = risk_score(ScoreInputs(tenant_id=ctx.tenant_id, alert_id=alert.id, events=events, asset_context=assets, intel_matches=intel), policy, computed_at=recorded.computed_at)
    a, b = recorded.model_dump(mode="json"), fresh.model_dump(mode="json")
    diff = [ScoreDiff(field=k, recorded=a.get(k), recomputed=b.get(k)) for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]
    return ok(ctx, ScoreReproduction(match=not diff, policy_version=recorded.policy_version, policy_known=known, inputs_source=source, events_used=len(events), events_at_scoring=at_scoring,
                                     diff=diff, notes=notes, recorded=a, recomputed=b))


@router.get("/alerts/{alert_id}", response_model=Envelope[AlertDetail])
def get_alert(alert_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ALERTS_READ, f"alert:{alert_id}")
    row = get_or_404(ctx.db, AlertRow, ctx, alert_id, "alert")
    return ok(ctx, alert_detail(ctx.db, row))


@router.patch("/alerts/{alert_id}", response_model=Envelope[AlertDetail])
def patch_alert(alert_id: str, body: AlertPatch, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ALERTS_UPDATE, f"alert:{alert_id}")
    row = get_or_404(ctx.db, AlertRow, ctx, alert_id, "alert", for_update=True)
    fields = body.model_fields_set
    if not fields:
        raise ApiError("VALIDATION_ERROR", "no changes supplied")
    before: dict[str, Any] = {}
    after: dict[str, Any] = {}
    if "status" in fields and body.status is not None and body.status.value != row.status:
        before["status"], after["status"] = row.status, body.status.value
        row.status = body.status.value
    if "owner_id" in fields and body.owner_id != row.owner_id:
        require_member(ctx.db, ctx, body.owner_id)
        before["owner_id"], after["owner_id"] = row.owner_id, body.owner_id
        row.owner_id = body.owner_id
    if "priority_override" in fields and body.priority_override is not None:
        ctx.require(Permission.ALERTS_OVERRIDE_PRIORITY, f"alert:{alert_id}")
        reason = body.priority_override.reason_code.strip()
        if not reason:
            raise ApiError("VALIDATION_ERROR", "reason_code is required for a priority override")
        before["priority"], after["priority"] = row.priority, body.priority_override.priority.value
        row.priority_override = {
            "priority": body.priority_override.priority.value, "reason_code": reason, "by": ctx.user_id,
            "at": utcnow().isoformat().replace("+00:00", "Z"), "computed_priority": row.score.get("priority"),
        }
        row.priority = body.priority_override.priority.value
        after["override_reason_code"] = reason
    if after:
        row.updated_at = utcnow()
        ctx.audit("alert.update", f"alert:{row.id}", {"before": before, "after": after})
        if "status" in after:
            ctx.db.flush()
            close_resolved_incidents(ctx.db, ctx.tenant_id, [row.id], correlation_id=ctx.request_id, actor=ctx.user_id)
    ctx.db.flush()
    return ok(ctx, alert_detail(ctx.db, row))


@router.get("/alerts/{alert_id}/events", response_model=Envelope[list[NormalizedEvent]])
def alert_events(alert_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ALERTS_READ, f"alert:{alert_id}")
    row = get_or_404(ctx.db, AlertRow, ctx, alert_id, "alert")
    evs = ctx.db.execute(
        select(NormalizedEventRow).where(NormalizedEventRow.tenant_id == ctx.tenant_id, NormalizedEventRow.alert_id == row.id)
        .order_by(NormalizedEventRow.event_time)
    ).scalars().all()
    return ok(ctx, [event_out(e) for e in evs])


# ---------------------------------------------------------------- evidence


class EvidenceDetail(Evidence):
    raw_ref: str | None = None
    raw_hash: str | None = None
    raw_received_at: datetime | None = None


@router.get("/evidence/{evidence_id}", response_model=Envelope[EvidenceDetail])
def get_evidence(evidence_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.EVIDENCE_READ, f"evidence:{evidence_id}")
    row = get_or_404(ctx.db, EvidenceRow, ctx, evidence_id, "evidence")
    raw = ctx.db.get(RawEventRow, row.raw_event_id) if row.raw_event_id else None
    if raw is not None and raw.tenant_id != ctx.tenant_id:
        raw = None
    detail = EvidenceDetail(
        **evidence_out(row).model_dump(),
        raw_ref=raw.payload_ref if raw else None, raw_hash=raw.payload_hash if raw else None,
        raw_received_at=raw.received_at if raw else None,
    )
    return ok(ctx, detail)


class RawPayload(BaseModel):
    evidence_id: str
    source: str
    received_at: datetime
    payload_sha256: str
    retention_class: str
    parser_version: str | None
    payload: Any


@router.get("/evidence/{evidence_id}/raw", response_model=Envelope[RawPayload])
def get_evidence_raw(evidence_id: str, ctx: RequestContext = Depends(current)):
    import json

    from triagepilot.ingestion import BlobIntegrityError
    from triagepilot_api.core.runtime_services import blobs

    ctx.require(Permission.EVIDENCE_READ_RAW, f"evidence:{evidence_id}")
    row = get_or_404(ctx.db, EvidenceRow, ctx, evidence_id, "evidence")
    raw = ctx.db.get(RawEventRow, row.raw_event_id) if row.raw_event_id else None
    if raw is None or raw.tenant_id != ctx.tenant_id:
        raise not_found("raw payload")
    if raw.retention_class == "expired":
        raise ApiError("RESOURCE_EXPIRED", "the raw payload was removed by the retention policy (its hash and metadata are kept)")
    try:
        payload = json.loads(blobs().get(raw.payload_ref).decode("utf-8"))
    except (KeyError, BlobIntegrityError, ValueError) as exc:
        raise ApiError("CONFLICT", "raw payload is unavailable or failed integrity verification") from exc
    ctx.audit("evidence.read_raw", f"evidence:{row.id}", {"raw_event_id": raw.id})
    return ok(ctx, RawPayload(
        evidence_id=row.id, source=raw.source, received_at=raw.received_at, payload_sha256=raw.payload_hash,
        retention_class=raw.retention_class, parser_version=raw.parser_version, payload=payload,
    ))
