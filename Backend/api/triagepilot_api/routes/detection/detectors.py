"""Threat detectors: the catalogue with the tenant's settings, tuning (admin), the findings, and the protection hub summary. Read: ``protection:read`` (every staff role); change: admin.

A detector is switched on or off and tuned PER TENANT (``detector_configs``); a setting is validated against the detector's own schema (422 naming the key) and the change is audited with its reason.
Findings are what the detectors produced at ingest (each one also raised or updated an alert).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import func, select

from triagepilot.authz import Permission
from triagepilot.detectors import ConfigError, registry
from triagepilot.telemetry import utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.detector_models import DetectorConfigRow, FindingRow
from triagepilot_api.detectors import runtime
from triagepilot_api.routes.helpers import Cursor, QueryTime, decode_cursor, encode_cursor, ok

router = APIRouter(route_class=UnitOfWorkRoute, tags=["detectors"])

Category = Literal["intrusion", "implant", "supply_chain", "ai_agent"]
Severity = Literal["informational", "low", "medium", "high", "critical"]
CATEGORY_TITLES = {"intrusion": "Attack in progress", "implant": "Remote access trojan / implant", "supply_chain": "Malicious code from a repository", "ai_agent": "Rogue AI agents"}


class DetectorOut(BaseModel):
    id: str
    category: Category
    title: str
    description: str
    version: str
    attack_ids: list[str]
    required_sources: list[str]  # plain English: the telemetry the detector cannot work without
    enabled: bool
    config: dict[str, Any]  # the tenant's effective settings (defaults + overrides), without the enabled flag
    config_schema: dict[str, Any]  # JSON Schema of the settings
    proof_state: Literal["proven_real_data", "not_yet_proven"]
    proof_note: str
    findings_7d: int
    last_finding_at: datetime | None = None


class DetectorList(BaseModel):
    items: list[DetectorOut]


class DetectorPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", json_schema_extra={"examples": [{'enabled': True, 'reason': 'switch the detector on again after the maintenance window'}]})  # valid for EVERY detector: a tool that replays the examples picks the detector at random, and a setting exists on one detector only
    enabled: StrictBool | None = None  # a JSON boolean only: 'yes' / 1 are refused, the switch must not flip on a coerced value
    config: dict[str, Any] | None = None  # keys to change; a key set to null goes back to the detector's default
    reason: str = Field(min_length=10, max_length=500)


class EntityOut(BaseModel):
    kind: Literal["host", "user", "agent", "repository"]
    value: str


class FindingOut(BaseModel):
    id: str
    detector_id: str
    detector_version: str
    category: Category
    severity: Severity
    title: str
    explanation: str
    entity: EntityOut
    evidence_event_ids: list[str]
    threshold: dict[str, Any]
    attack_ids: list[str]
    alert_id: str | None = None
    proposed_action_id: str | None = None
    created_at: datetime


class FindingPage(BaseModel):
    items: list[FindingOut]
    next_cursor: str | None = None


def _finding_out(r: FindingRow) -> FindingOut:
    return FindingOut(id=r.id, detector_id=r.detector_id, detector_version=r.detector_version, category=r.category, severity=r.severity, title=r.title,  # type: ignore[arg-type]
                      explanation=r.explanation, entity=r.entity, evidence_event_ids=list(r.evidence_event_ids or []), threshold=dict(r.threshold or {}),  # type: ignore[arg-type]
                      attack_ids=list(r.attack_ids or []), alert_id=r.alert_id, proposed_action_id=r.proposed_action_id, created_at=r.created_at)


def _detector(ctx: RequestContext, detector_id: str):  # noqa: ANN202
    try:
        return registry.get(detector_id)
    except KeyError:
        raise not_found("detector") from None


def _stats(ctx: RequestContext, since: datetime) -> dict[str, tuple[int, datetime | None]]:
    rows = ctx.db.execute(select(FindingRow.detector_id, func.count(), func.max(FindingRow.created_at)).where(
        FindingRow.tenant_id == ctx.tenant_id, FindingRow.created_at >= since).group_by(FindingRow.detector_id)).all()
    return {d: (int(n), last) for d, n, last in rows}


def _last_any(ctx: RequestContext) -> dict[str, datetime]:
    return {d: last for d, last in ctx.db.execute(select(FindingRow.detector_id, func.max(FindingRow.created_at)).where(FindingRow.tenant_id == ctx.tenant_id).group_by(FindingRow.detector_id))}


def _schema_out(schema: dict[str, Any]) -> dict[str, Any]:
    hidden = ("enabled", "agents")  # enabled is its own field; agents are the tenant's registered agents, passed in by the runtime, not tuned here
    return {**schema, "properties": {k: v for k, v in (schema.get("properties") or {}).items() if k not in hidden}}


def _out(ctx: RequestContext, det, row: DetectorConfigRow | None, stats: dict[str, tuple[int, datetime | None]], last: dict[str, datetime]) -> DetectorOut:  # noqa: ANN001
    enabled, _ = runtime.split_enabled(det, row)
    try:
        cfg = runtime.effective_config(det, row)
    except ConfigError:  # a stored override that no longer satisfies the schema: show the defaults and keep the detector reported as off by the runtime
        cfg = {**det.default_config}
    cfg.pop("enabled", None)
    cfg.pop("agents", None)
    n, _l = stats.get(det.id, (0, None))
    return DetectorOut(id=det.id, category=det.category, title=det.title, description=det.description, version=det.version, attack_ids=list(det.attack_ids),
                       required_sources=[s.description for s in det.required_sources], enabled=enabled, config=cfg, config_schema=_schema_out(dict(det.config_schema)),
                       proof_state=det.proof_state, proof_note=det.proof_note, findings_7d=n, last_finding_at=last.get(det.id))


def _rows(ctx: RequestContext) -> dict[str, DetectorConfigRow]:
    return {r.detector_id: r for r in ctx.db.execute(select(DetectorConfigRow).where(DetectorConfigRow.tenant_id == ctx.tenant_id)).scalars()}


@router.get("/detectors", response_model=Envelope[DetectorList])
def list_detectors(ctx: RequestContext = Depends(current), category: Category | None = None):
    """The catalogue of threat detectors with this tenant's settings: switched on or off, the effective thresholds and their JSON Schema, the telemetry each one needs, its ATT&CK techniques, whether it has been proven on real data (and a note on how), the findings of the last 7 days and the time of the last one. Filter by `category`."""
    ctx.require(Permission.PROTECTION_READ, "detectors")
    rows, stats, last = _rows(ctx), _stats(ctx, utcnow() - timedelta(days=7)), _last_any(ctx)
    return ok(ctx, DetectorList(items=[_out(ctx, d, rows.get(d.id), stats, last) for d in registry.all_detectors() if category is None or d.category == category]))


@router.get("/detectors/{detector_id}", response_model=Envelope[DetectorOut])
def get_detector(detector_id: str, ctx: RequestContext = Depends(current)):
    """One detector with the tenant's settings, the JSON Schema of those settings, its ATT&CK techniques and its proof state."""
    ctx.require(Permission.PROTECTION_READ, f"detector:{detector_id}")
    det = _detector(ctx, detector_id)
    return ok(ctx, _out(ctx, det, _rows(ctx).get(det.id), _stats(ctx, utcnow() - timedelta(days=7)), _last_any(ctx)))


@router.patch("/detectors/{detector_id}", response_model=Envelope[DetectorOut])
def patch_detector(detector_id: str, body: DetectorPatch, ctx: RequestContext = Depends(current)):
    """Switch a detector on or off and/or change its thresholds for this tenant (admin). The settings are validated against the detector's schema; the change is audited with its reason and takes
    effect at the next ingest. A setting belongs to one detector: for example `{"config": {"min_distinct_commands": 6}, "reason": "lower the threshold for the jump hosts"}` is for intrusion.discovery_burst
    (each detector's `config_schema` lists its settings); another detector answers 422."""
    ctx.require(Permission.ADMIN_SETTINGS, f"detector:{detector_id}")
    det = _detector(ctx, detector_id)
    if body.enabled is None and body.config is None:
        raise ApiError("VALIDATION_ERROR", "nothing to change: send enabled and/or config")
    row = ctx.db.get(DetectorConfigRow, (ctx.tenant_id, det.id))
    enabled, overrides = runtime.split_enabled(det, row)
    before = {"enabled": enabled, "config": dict(overrides)}
    if body.config is not None:
        merged = dict(overrides)
        for k, v in body.config.items():
            if k == "enabled":
                raise ApiError("VALIDATION_ERROR", "set the enabled flag with the top-level 'enabled', not inside config", [{"field": "config.enabled"}])
            if v is None:
                merged.pop(k, None)
            else:
                merged[k] = v
        try:
            registry.resolve_config(det, merged)
        except ConfigError as exc:
            raise ApiError("VALIDATION_ERROR", str(exc)[:300], [{"field": "config"}]) from None
        overrides = merged
    if body.enabled is not None:
        enabled = body.enabled
    now = utcnow()
    if row is None:
        row = DetectorConfigRow(tenant_id=ctx.tenant_id, detector_id=det.id, enabled=enabled, config=overrides, updated_by=ctx.user_id, updated_at=now)
        ctx.db.add(row)
    else:
        row.enabled, row.config, row.updated_by, row.updated_at = enabled, overrides, ctx.user_id, now
    ctx.audit("detector.update", f"detector:{det.id}", {"before": before, "after": {"enabled": enabled, "config": overrides}, "reason": body.reason})
    ctx.db.flush()
    runtime.forget(ctx.tenant_id)
    ctx.db.info.get("tp_detector_sets", {}).pop(ctx.tenant_id, None)
    return ok(ctx, _out(ctx, det, row, _stats(ctx, utcnow() - timedelta(days=7)), _last_any(ctx)))


SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")


def _findings(ctx: RequestContext, cursor: str | None, limit: int, *, detector_id: str | None = None, category: str | None = None, severity: str | None = None,
              min_severity: str | None = None, since: datetime | None = None) -> FindingPage:
    off = decode_cursor(cursor)
    stmt = select(FindingRow).where(FindingRow.tenant_id == ctx.tenant_id)
    if detector_id:
        stmt = stmt.where(FindingRow.detector_id == detector_id)
    if category:
        stmt = stmt.where(FindingRow.category == category)
    if severity:
        stmt = stmt.where(FindingRow.severity == severity)
    if min_severity:  # this severity or worse
        stmt = stmt.where(FindingRow.severity.in_(SEVERITY_ORDER[SEVERITY_ORDER.index(min_severity):]))
    if since is not None:
        stmt = stmt.where(FindingRow.created_at >= since)
    rows = ctx.db.execute(stmt.order_by(FindingRow.created_at.desc(), FindingRow.id.desc()).offset(off).limit(limit + 1)).scalars().all()
    nxt = encode_cursor(off + limit) if len(rows) > limit else None
    return FindingPage(items=[_finding_out(r) for r in rows[:limit]], next_cursor=nxt)


@router.get("/detectors/{detector_id}/findings", response_model=Envelope[FindingPage])
def detector_findings(detector_id: str, ctx: RequestContext = Depends(current), severity: Severity | None = None, min_severity: Severity | None = None, since: QueryTime = None,
                      limit: int = Query(50, ge=1, le=200), cursor: Cursor = None):
    """The findings of one detector for this tenant, newest first. Filter by exact `severity` or by `min_severity` (this severity or worse) and by `since` (an ISO-8601 date-time); page with `limit` and `cursor`."""
    ctx.require(Permission.PROTECTION_READ, f"detector:{detector_id}")
    det = _detector(ctx, detector_id)
    return ok(ctx, _findings(ctx, cursor, limit, detector_id=det.id, severity=severity, min_severity=min_severity, since=since))


@router.get("/findings", response_model=Envelope[FindingPage])
def list_findings(ctx: RequestContext = Depends(current), category: Category | None = None, severity: Severity | None = Query(None, description="Exactly this severity"),
                  min_severity: Severity | None = Query(None, description="This severity or worse"), since: QueryTime = None, limit: int = Query(50, ge=1, le=200), cursor: Cursor = None):
    """The findings of every detector for this tenant, newest first. Filter by `category`, exact `severity`, `min_severity` (this severity or worse) and `since` (an ISO-8601 date-time); page with `limit` and `cursor`."""
    ctx.require(Permission.PROTECTION_READ, "findings")
    return ok(ctx, _findings(ctx, cursor, limit, category=category, severity=severity, min_severity=min_severity, since=since))


class ProofCount(BaseModel):
    proven: int
    not_yet_proven: int


class CategorySummary(BaseModel):
    category: Category
    title: str
    detectors_total: int
    detectors_enabled: int
    findings_24h: int
    findings_7d: int
    last_finding_at: datetime | None = None
    proof: ProofCount


class ProtectionSummary(BaseModel):
    categories: list[CategorySummary]
    generated_at: datetime


@router.get("/protection/summary", response_model=Envelope[ProtectionSummary])
def protection_summary(ctx: RequestContext = Depends(current)):
    """The threat-protection hub: for each of the four categories how many detectors exist and are switched on for this tenant, the findings of the last 24 hours / 7 days, the last finding and how many
    detectors are proven on real data. Computed live from the detectors and the findings; a category with no implemented detector says so (total 0), it is never shown as covered."""
    ctx.require(Permission.PROTECTION_READ, "protection")
    now = utcnow()
    rows = _rows(ctx)
    c24 = dict(ctx.db.execute(select(FindingRow.category, func.count()).where(FindingRow.tenant_id == ctx.tenant_id, FindingRow.created_at >= now - timedelta(hours=24)).group_by(FindingRow.category)).all())
    c7 = dict(ctx.db.execute(select(FindingRow.category, func.count()).where(FindingRow.tenant_id == ctx.tenant_id, FindingRow.created_at >= now - timedelta(days=7)).group_by(FindingRow.category)).all())
    last = dict(ctx.db.execute(select(FindingRow.category, func.max(FindingRow.created_at)).where(FindingRow.tenant_id == ctx.tenant_id).group_by(FindingRow.category)).all())
    out = []
    for cat, title in CATEGORY_TITLES.items():
        dets = [d for d in registry.all_detectors() if d.category == cat]
        proven = sum(1 for d in dets if d.proof_state == "proven_real_data")
        out.append(CategorySummary(category=cat, title=title, detectors_total=len(dets), detectors_enabled=sum(1 for d in dets if runtime.split_enabled(d, rows.get(d.id))[0]),  # type: ignore[arg-type]
                                   findings_24h=int(c24.get(cat, 0)), findings_7d=int(c7.get(cat, 0)), last_finding_at=last.get(cat), proof=ProofCount(proven=proven, not_yet_proven=len(dets) - proven)))
    return ok(ctx, ProtectionSummary(categories=out, generated_at=now))


def _known_detector(detector_ids: list[str]) -> None:
    """A notification rule may name only detectors that exist: the registry's, and the repository scanner whose findings are recorded as detector findings."""
    from triagepilot_api.scans.runner import DETECTOR_ID

    unknown = [d for d in detector_ids if d != DETECTOR_ID and d not in registry.REGISTRY]
    if unknown:
        raise ValueError(f"unknown detector: {unknown[0]}")


def _install_detector_check() -> None:
    from triagepilot_api.work import finding_notifications

    finding_notifications.DETECTOR_ID_CHECK = _known_detector


_install_detector_check()
