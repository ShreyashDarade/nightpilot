"""Intelligence: IOC lookup + sightings, ATT&CK technique stats, assets, vulnerabilities (spec 4.7, 12.1)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core import latency as perf
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.core.serializers import alert_summary
from triagepilot_api.db.models import LEAN_ALERT, AlertRow, AssetRow, VulnerabilityRow
from triagepilot_api.detection import intel
from triagepilot_api.routes.helpers import ok
from triagepilot_schemas import AlertSummary, AssetRecord, IntelLookup, TechniqueStat, VulnerabilityRecord

router = APIRouter(route_class=UnitOfWorkRoute, tags=["intelligence"])


class TechniqueDetail(TechniqueStat):
    alerts: list[AlertSummary] = []


class AssetDetail(AssetRecord):
    alerts: list[AlertSummary] = []
    vulnerabilities: list[VulnerabilityRecord] = []


@router.get("/intel/lookup", response_model=Envelope[IntelLookup], dependencies=[Depends(limit("search"))])
def lookup(ctx: RequestContext = Depends(current), indicator: str = Query(min_length=1, max_length=2048)):
    ctx.require(Permission.INTEL_READ, "intel")
    if not indicator.strip():
        raise ApiError("VALIDATION_ERROR", "indicator is required")
    result = intel.build_lookup(ctx.db, ctx.tenant_id, indicator)
    return ok(ctx, result)


@router.get("/intel/iocs", response_model=Envelope[list[IntelLookup]])
def iocs(ctx: RequestContext = Depends(current), type: str | None = None, q: str | None = Query(None, max_length=200),  # noqa: A002
         limit: int = Query(50, ge=1, le=200)):
    ctx.require(Permission.INTEL_READ, "intel")
    def build() -> list[IntelLookup]:
        candidates: list[tuple[int, str]] = []
        for ind in intel.tenant_indicators(ctx.db, ctx.tenant_id):  # up to 400 indicators
            if q and q.lower() not in ind.lower():
                continue
            if type and intel.classify(ind) != type:
                continue
            obs, _ = intel.provider_lookup(ind)  # the offline provider: no database, no network
            if obs:
                candidates.append((max(o.confidence for o in obs), ind))
        candidates.sort(key=lambda c: (-c[0], c[1]))
        out = [intel.build_lookup(ctx.db, ctx.tenant_id, ind) for _, ind in candidates[:limit]]  # the database lookups (sightings) only for the indicators that can be returned
        out.sort(key=lambda r: (-max((o.confidence for o in r.observations), default=0), -r.sightings_event_count, r.indicator))
        return out

    return ok(ctx, list(perf.cached(ctx.tenant_id, f"iocs:{type or ''}:{q or ''}:{limit}", ("alerts",), 30.0, build))[:limit])


@router.get("/intel/techniques", response_model=Envelope[list[TechniqueStat]])
def techniques(ctx: RequestContext = Depends(current), tactic: str | None = None, q: str | None = Query(None, max_length=100)):
    ctx.require(Permission.INTEL_READ, "intel")
    rows = list(perf.cached(ctx.tenant_id, "techniques", ("alerts",), 30.0, lambda: intel.technique_stats(ctx.db, ctx.tenant_id)))
    if tactic:
        rows = [r for r in rows if tactic.lower() in [t.lower() for t in r.tactics]]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in r.technique.lower() or ql in r.name.lower()]
    rows.sort(key=lambda r: (-r.alert_count, r.technique))
    return ok(ctx, rows)


@router.get("/intel/techniques/{technique}", response_model=Envelope[TechniqueDetail])
def technique_detail(technique: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INTEL_READ, f"technique:{technique}")
    tid = technique.upper()
    stat = next((r for r in perf.cached(ctx.tenant_id, "techniques", ("alerts",), 30.0, lambda: intel.technique_stats(ctx.db, ctx.tenant_id))
                 if r.technique == tid), None)
    if stat is None:
        raise not_found("technique")
    alerts = [a for a in ctx.db.execute(select(AlertRow).options(*LEAN_ALERT).where(AlertRow.tenant_id == ctx.tenant_id)
                                        .order_by(AlertRow.last_seen.desc()).limit(500)).scalars()
              if any(t == tid or t.startswith(tid + ".") for t in a.attack_techniques)][:50]
    return ok(ctx, TechniqueDetail(**stat.model_dump(), alerts=[alert_summary(a) for a in alerts]))


# ---------------------------------------------------------------- assets / vulnerabilities


@router.get("/assets", response_model=Envelope[list[AssetRecord]])
def list_assets(ctx: RequestContext = Depends(current), kind: str | None = None, q: str | None = Query(None, max_length=200),
                min_criticality: int | None = Query(None, ge=0, le=100), limit: int = Query(200, ge=1, le=500)):
    ctx.require(Permission.INTEL_READ, "assets")
    stmt = select(AssetRow).where(AssetRow.tenant_id == ctx.tenant_id)
    if kind:
        stmt = stmt.where(AssetRow.kind == kind)
    if min_criticality is not None:
        stmt = stmt.where(AssetRow.criticality >= min_criticality)
    if q:
        esc = q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        stmt = stmt.where(AssetRow.value.ilike(f"%{esc}%", escape="\\"))
    rows = ctx.db.execute(stmt.order_by(AssetRow.criticality.desc().nulls_last(), AssetRow.value).limit(limit)).scalars().all()
    ac, vc = intel.open_alert_counts(ctx.db, ctx.tenant_id, {(a.kind, a.value) for a in rows}), intel.open_vuln_counts(ctx.db, ctx.tenant_id)
    return ok(ctx, [intel.asset_out(a, ac.get((a.kind, a.value), 0), vc.get(a.id, 0)) for a in rows])


@router.get("/assets/{asset_id}", response_model=Envelope[AssetDetail])
def get_asset(asset_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INTEL_READ, f"asset:{asset_id}")
    a = ctx.db.execute(select(AssetRow).where(AssetRow.tenant_id == ctx.tenant_id, AssetRow.id == asset_id)).scalar_one_or_none()
    if a is None:
        raise not_found("asset")
    ac, vc = intel.open_alert_counts(ctx.db, ctx.tenant_id, {(a.kind, a.value)}), intel.open_vuln_counts(ctx.db, ctx.tenant_id)
    alerts = [r for r in ctx.db.execute(select(AlertRow).where(AlertRow.tenant_id == ctx.tenant_id)
                                        .order_by(AlertRow.last_seen.desc()).limit(2000)).scalars()
              if any(e["kind"] == a.kind and e["value"] == a.value for e in r.entities)][:50]
    vulns = ctx.db.execute(select(VulnerabilityRow).where(VulnerabilityRow.tenant_id == ctx.tenant_id, VulnerabilityRow.asset_id == a.id)
                           .order_by(VulnerabilityRow.cvss.desc().nulls_last())).scalars().all()
    return ok(ctx, AssetDetail(**intel.asset_out(a, ac.get((a.kind, a.value), 0), vc.get(a.id, 0)).model_dump(),
                               alerts=[alert_summary(r) for r in alerts], vulnerabilities=[intel.vuln_out(v, a.value) for v in vulns]))


@router.get("/vulnerabilities", response_model=Envelope[list[VulnerabilityRecord]])
def list_vulnerabilities(ctx: RequestContext = Depends(current), exploited_status: str | None = None, patch_state: str | None = None,
                         asset_id: str | None = None, limit: int = Query(200, ge=1, le=500)):
    ctx.require(Permission.INTEL_READ, "vulnerabilities")
    stmt = select(VulnerabilityRow, AssetRow.value).join(AssetRow, AssetRow.id == VulnerabilityRow.asset_id).where(
        VulnerabilityRow.tenant_id == ctx.tenant_id, AssetRow.tenant_id == ctx.tenant_id)
    if exploited_status:
        stmt = stmt.where(VulnerabilityRow.exploited_status == exploited_status)
    if patch_state:
        stmt = stmt.where(VulnerabilityRow.patch_state == patch_state)
    if asset_id:
        stmt = stmt.where(VulnerabilityRow.asset_id == asset_id)
    rows = ctx.db.execute(stmt.order_by(VulnerabilityRow.cvss.desc().nulls_last(), VulnerabilityRow.cve_id).limit(limit)).all()
    return ok(ctx, [intel.vuln_out(v, val) for v, val in rows])
