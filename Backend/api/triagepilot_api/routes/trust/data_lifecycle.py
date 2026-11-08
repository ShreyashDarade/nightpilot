"""Data lifecycle administration (admin only): retention policy and runs, full tenant exports, usage metering."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, ConfigDict, StrictBool
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.db.models import DataExportRow, RetentionPolicyRow, RetentionRunRow
from triagepilot_api.routes.helpers import MAX_LIMIT, QueryFrom, QueryTime, bounded_window, ok
from triagepilot_api.trust import metering, retention
from triagepilot_api.trust import tenant_export as exports

router = APIRouter(route_class=UnitOfWorkRoute, tags=["admin"])


# ------------------------------------------------------------------ retention


class RetentionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    days: dict[str, Any]  # checked by retention.validate_days (pydantic would coerce true -> 1 and "30" -> 30)


class RetentionOut(BaseModel):
    days: dict[str, int]
    defaults: dict[str, int]
    updated_at: datetime | None = None
    updated_by: str | None = None
    notes: dict[str, str]


class RunOut(BaseModel):
    id: str
    trigger: str
    status: str
    results: dict[str, Any]
    error_category: str | None = None
    attempts: int
    retry_of: str | None = None
    created_by: str
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    derived: dict[str, Any] = {}  # FR-016: what was derived from the removed data (cached reads dropped, search-index deletions pending retry)


NOTES = {
    "raw_events": "the original payload is removed; the record keeps its hash and metadata",
    "normalized_events": "events of CLOSED alerts only",
    "embeddings": "not applicable: this build stores no embeddings (a schema test guards that)",
    "model_traces": "step traces of finished investigation runs; verdicts are kept",
    "cases": "CLOSED cases with their timeline",
    "audit": "append-only: not deleted here; keep at least 365 days by archiving to the audit sink",
    "exports": "finished export packages",
}


def _retention_out(ctx: RequestContext) -> RetentionOut:
    row = ctx.db.get(RetentionPolicyRow, ctx.tenant_id)
    return RetentionOut(days=retention.effective_days(ctx.db, ctx.tenant_id), defaults=dict(retention.DEFAULTS), updated_at=row.updated_at if row else None,
                        updated_by=row.updated_by if row else None, notes=NOTES)


def _run_out(r: RetentionRunRow) -> RunOut:
    results = {k: v for k, v in (r.results or {}).items() if not k.startswith("_")}
    return RunOut(id=r.id, trigger=r.trigger, status=r.status, results=results, error_category=r.error_category, attempts=r.attempts, retry_of=r.retry_of, created_by=r.created_by,
                  created_at=r.created_at, started_at=r.started_at, finished_at=r.finished_at, derived=(r.results or {}).get("_derived") or {})


@router.get("/admin/retention", response_model=Envelope[RetentionOut])
def get_retention(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS_READ, "retention")
    return ok(ctx, _retention_out(ctx))


@router.put("/admin/retention", response_model=Envelope[RetentionOut])
def put_retention(body: RetentionIn, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, "retention")
    new = retention.validate_days(body.days)
    row = ctx.db.execute(select(RetentionPolicyRow).where(RetentionPolicyRow.tenant_id == ctx.tenant_id).with_for_update()).scalar_one_or_none()
    before = retention.effective_days(ctx.db, ctx.tenant_id)
    if row is None:
        row = RetentionPolicyRow(tenant_id=ctx.tenant_id, days={})
        ctx.db.add(row)
    row.days = {**(row.days or {}), **new}
    row.updated_by, row.updated_at = ctx.user_id, utcnow()
    ctx.db.flush()
    after = retention.effective_days(ctx.db, ctx.tenant_id)
    changed = {k: {"before": before[k], "after": after[k]} for k in after if after[k] != before[k]}
    if changed:
        ctx.audit("admin.retention.update", "retention", {"changed": changed})
    return ok(ctx, _retention_out(ctx))


@router.post("/admin/retention/run", response_model=Envelope[RunOut], status_code=202)
def run_retention(background: BackgroundTasks, ctx: RequestContext = Depends(current)):
    """Enforce the policy now (the schedule runs it daily). Runs after this request commits; poll /admin/retention/runs."""
    ctx.require(Permission.ADMIN_SETTINGS, "retention")
    busy = ctx.db.execute(select(RetentionRunRow.id).where(RetentionRunRow.tenant_id == ctx.tenant_id, RetentionRunRow.status.in_(["queued", "running"])).limit(1)).first()
    if busy:
        raise ApiError("CONFLICT", "a retention run is already queued or running")
    run = retention.queue_run(ctx.db, ctx.tenant_id, trigger="manual", actor=ctx.user_id)
    ctx.audit("retention.run_requested", f"retention_run:{run.id}", {})
    background.add_task(retention.execute, ctx.tenant_id, run.id)
    return ok(ctx, _run_out(run))


@router.get("/admin/retention/runs", response_model=Envelope[list[RunOut]])
def list_runs(ctx: RequestContext = Depends(current), limit: int = Query(20, ge=1, le=MAX_LIMIT)):  # noqa: A002
    ctx.require(Permission.ADMIN_SETTINGS_READ, "retention")
    rows = ctx.db.execute(select(RetentionRunRow).where(RetentionRunRow.tenant_id == ctx.tenant_id).order_by(RetentionRunRow.created_at.desc()).limit(limit)).scalars().all()
    return ok(ctx, [_run_out(r) for r in rows])


@router.post("/admin/retention/runs/{run_id}/retry", response_model=Envelope[RunOut], status_code=202)
def retry_run(run_id: str, background: BackgroundTasks, ctx: RequestContext = Depends(current)):
    """Re-run only the classes that failed."""
    ctx.require(Permission.ADMIN_SETTINGS, f"retention_run:{run_id}")
    old = ctx.db.execute(select(RetentionRunRow).where(RetentionRunRow.tenant_id == ctx.tenant_id, RetentionRunRow.id == run_id)).scalar_one_or_none()
    if old is None:
        raise not_found("retention run")
    if old.status != "failed":
        raise ApiError("CONFLICT", "only a failed run can be retried")
    failed = sorted(c for c, v in (old.results or {}).items() if not c.startswith("_") and isinstance(v, dict) and "error" in v)
    run = retention.queue_run(ctx.db, ctx.tenant_id, trigger="retry", actor=ctx.user_id, only=failed or None, retry_of=old.id)
    ctx.audit("retention.run_requested", f"retention_run:{run.id}", {"retry_of": old.id, "classes": failed})
    background.add_task(retention.execute, ctx.tenant_id, run.id)
    return ok(ctx, _run_out(run))


# ------------------------------------------------------------------ exports


class ExportOut(BaseModel):
    id: str
    status: str
    progress: int
    created_at: datetime
    created_by: str
    files: list[dict[str, Any]] = []
    manifest_sha256: str | None = None
    download_url: str | None = None
    error: str | None = None


def _export_out(e: DataExportRow) -> ExportOut:
    return ExportOut(id=e.id, status=e.status, progress=e.progress, created_at=e.created_at, created_by=e.created_by, files=list(e.files or []), manifest_sha256=e.manifest_sha256,
                     download_url=f"/v1/admin/exports/{e.id}/download" if e.status == "ready" else None, error=e.error)


@router.post("/admin/exports", response_model=Envelope[ExportOut], status_code=202, dependencies=[Depends(limit("export"))])
def create_export(background: BackgroundTasks, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, "exports")
    busy = ctx.db.execute(select(DataExportRow.id).where(DataExportRow.tenant_id == ctx.tenant_id, DataExportRow.status.in_(["queued", "running"])).limit(1)).first()
    if busy:
        raise ApiError("CONFLICT", "an export is already being prepared")
    e = DataExportRow(id=new_id("exp"), tenant_id=ctx.tenant_id, status="queued", progress=0, files=[], created_by=ctx.user_id, created_at=utcnow())
    ctx.db.add(e)
    ctx.db.flush()
    ctx.audit("admin.export.start", f"export:{e.id}", {})
    background.add_task(exports.start, ctx.tenant_id, e.id)
    return ok(ctx, _export_out(e))


@router.get("/admin/exports", response_model=Envelope[list[ExportOut]])
def list_exports(ctx: RequestContext = Depends(current), limit: int = Query(20, ge=1, le=MAX_LIMIT)):  # noqa: A002
    ctx.require(Permission.ADMIN_SETTINGS, "exports")
    rows = ctx.db.execute(select(DataExportRow).where(DataExportRow.tenant_id == ctx.tenant_id).order_by(DataExportRow.created_at.desc()).limit(limit)).scalars().all()
    return ok(ctx, [_export_out(r) for r in rows])


def _export(ctx: RequestContext, export_id: str) -> DataExportRow:
    e = ctx.db.execute(select(DataExportRow).where(DataExportRow.tenant_id == ctx.tenant_id, DataExportRow.id == export_id)).scalar_one_or_none()
    if e is None:
        raise not_found("export")
    return e


@router.get("/admin/exports/{export_id}", response_model=Envelope[ExportOut])
def get_export(export_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, f"export:{export_id}")
    return ok(ctx, _export_out(_export(ctx, export_id)))


@router.get("/admin/exports/{export_id}/download", dependencies=[Depends(limit("export"))])
def download_export(export_id: str, request: Request, ctx: RequestContext = Depends(current)) -> Response:
    ctx.require(Permission.ADMIN_SETTINGS, f"export:{export_id}")
    e = _export(ctx, export_id)
    if e.status == "expired":
        raise ApiError("RESOURCE_EXPIRED", "this export was removed by the retention policy")
    path = exports.zip_path(ctx.tenant_id, e.id)
    if e.status != "ready" or not path.is_file():
        raise ApiError("CONFLICT", f"the export is {e.status}; download is available once it is ready")
    ctx.audit("admin.export.download", f"export:{e.id}", {"bytes": path.stat().st_size, "manifest_sha256": e.manifest_sha256})
    return FileResponse(path, media_type="application/zip", filename=f"triagepilot-export-{e.id}.zip", headers={"X-Manifest-SHA256": e.manifest_sha256 or "", "Cache-Control": "no-store"})


# ------------------------------------------------------------------ metering


class MeteringDay(BaseModel):
    day: str
    ingest_events: int
    analyzed_alerts: int
    model_tokens: int


class MeteringOut(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    from_: str
    to: str
    ingest_events: int
    analyzed_alerts: int
    model_tokens: int
    storage_bytes: int
    connector_count: int
    daily: list[MeteringDay]


@router.get("/usage/metering", response_model=None, responses={200: {"description": "The usage as the standard envelope (format=json) or as CSV (format=csv)", "content": {"application/json": {"schema": {"type": "object"}}, "text/csv": {"schema": {"type": "string"}}}}}, description="A schema-valid window is always answered. A window longer than the limit (366 days) is cut to its newest days, and a `from` that is not before `to` is cut to the last second before `to`; every cut is reported in `meta.warnings`, never as an error.")
def usage_metering(ctx: RequestContext = Depends(current), from_: QueryFrom = None, to: QueryTime = None, format: Literal["json", "csv"] = "json"):  # noqa: A002
    ctx.require(Permission.ADMIN_SETTINGS_READ, "usage")
    start, end, warnings = bounded_window(from_, to, default_days=30, max_days=metering.MAX_WINDOW_DAYS)
    m = metering.usage(ctx.db, ctx.tenant_id, start, end)
    if format == "csv":
        ctx.audit("usage.export", "usage", {"from": m["from"], "to": m["to"]})
        return Response(metering.to_csv(m), media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="usage-{ctx.tenant_id}-{start:%Y-%m-%d}-{end:%Y-%m-%d}.csv"', "Cache-Control": "no-store"})
    return ok(ctx, m, warnings=warnings or None)


# ------------------------------------------------------------------ customer portal


class PortalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    comments_enabled: StrictBool


class PortalOut(BaseModel):
    comments_enabled: bool
    role: str = "customer_viewer"
    can_see: list[str] = ["overview", "incidents", "cases", "reports"]


@router.get("/admin/portal", response_model=Envelope[PortalOut])
def get_portal(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS_READ, "portal")
    from triagepilot_api.db.models import TenantPolicyRow

    row = ctx.db.get(TenantPolicyRow, ctx.tenant_id)
    return ok(ctx, PortalOut(comments_enabled=bool(row and row.portal_comments)))


@router.put("/admin/portal", response_model=Envelope[PortalOut])
def put_portal(body: PortalIn, ctx: RequestContext = Depends(current)):
    """Whether customer_viewer users may comment on their cases (read-only otherwise)."""
    ctx.require(Permission.ADMIN_SETTINGS, "portal")
    from triagepilot_api.db.models import TenantPolicyRow

    row = ctx.db.get(TenantPolicyRow, ctx.tenant_id)
    if row is None:
        row = TenantPolicyRow(tenant_id=ctx.tenant_id, rule_packs=[], portal_comments=False)
        ctx.db.add(row)
    if row.portal_comments != body.comments_enabled:
        ctx.audit("admin.portal.update", "portal", {"comments_enabled": {"before": bool(row.portal_comments), "after": body.comments_enabled}})
    row.portal_comments, row.updated_by, row.updated_at = body.comments_enabled, ctx.user_id, utcnow()
    ctx.db.flush()
    return ok(ctx, PortalOut(comments_enabled=body.comments_enabled))
