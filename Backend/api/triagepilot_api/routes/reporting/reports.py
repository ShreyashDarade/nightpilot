"""Reports: live SOC metrics, generated reports (202, off-request), exports, schedules (spec 4.13, FR-020)."""

from __future__ import annotations

import hashlib
import re
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core import latency as perf
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.db.models import CaseRow, ReportRow, ReportScheduleRow
from triagepilot_api.reporting import calculations as reporting_calc
from triagepilot_api.reporting import pdf_render
from triagepilot_api.reporting import service as svc
from triagepilot_api.routes.helpers import (
    QueryFrom,
    QueryTime,
    bounded_window,
    idem_lookup,
    idem_store,
    idempotency_key,
    ok,
    request_hash,
)
from triagepilot_schemas import Report, ReportParams, ReportSchedule, ReportSummary, SocMetrics

router = APIRouter(route_class=UnitOfWorkRoute, tags=["reports"])

_EMAIL = re.compile(r"^[^@\s,;]{1,64}@[^@\s,;]{1,255}\.[A-Za-z]{2,}$")


class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["soc_metrics", "incident", "executive"]
    title: str | None = Field(default=None, max_length=300)
    params: ReportParams


class ReportAccepted(BaseModel):
    report_id: str
    status_url: str
    status: str = "generating"


class ScheduleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["soc_metrics", "executive"]
    title: str = Field(min_length=1, max_length=300)
    frequency: Literal["daily", "weekly", "monthly"]
    window: Literal["24h", "7d", "30d"]
    timezone: str = "UTC"
    recipients: list[str] = Field(default_factory=list, max_length=20)


@router.get("/reports/soc-metrics", response_model=Envelope[SocMetrics], description="A schema-valid window is always answered. A window longer than the limit (92 days) is cut to its newest days, and a `from` that is not before `to` is cut to the last second before `to`; every cut is reported in `meta.warnings`, never as an error.")
def soc_metrics(ctx: RequestContext = Depends(current), from_: QueryFrom = None, to: QueryTime = None,
                tz: str = "UTC"):
    ctx.require(Permission.REPORTS_READ, "reports")
    wf, wt, warnings = bounded_window(from_, to, default_days=7, max_days=reporting_calc.MAX_WINDOW_DAYS)
    try:
        reporting_calc.zone(tz)
    except ApiError:  # a free string in the schema: an unknown zone is answered in UTC and says so (a report REQUEST with an unknown timezone is still refused)
        warnings.append("the time zone was not recognised (use an IANA name such as 'Asia/Kolkata'): the metrics are in UTC")
        tz = "UTC"
    key = f"soc:{from_.isoformat() if from_ else '-'}:{to.isoformat() if to else '-'}:{tz}"
    # default windows end at "now", so the TTL stays short; any committed write to a source table invalidates immediately
    return ok(ctx, perf.cached(ctx.tenant_id, key, reporting_calc.METRICS_DEPS, 10.0,
                               lambda: reporting_calc.compute_metrics(ctx.db, ctx.tenant_id, wf, wt, tz)), warnings=warnings or None)


@router.post("/reports", response_model=Envelope[ReportAccepted], status_code=202)
def create_report(body: ReportCreate, request: Request, background: BackgroundTasks, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.REPORTS_GENERATE, "reports")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump(mode="json"))
    cached = idem_lookup(ctx, "report.create", key, h)
    if cached is not None:
        return cached  # a replay never starts a second generation
    p = body.params
    reporting_calc.validate_window(p.window_from, p.window_to)
    reporting_calc.zone(p.timezone)
    if body.type == "incident":
        if not p.case_id:
            raise ApiError("VALIDATION_ERROR", "params.case_id is required for incident reports")
        if ctx.db.execute(select(CaseRow.id).where(CaseRow.tenant_id == ctx.tenant_id, CaseRow.id == p.case_id)).first() is None:
            raise not_found("case")  # other tenants' cases are indistinguishable from missing ones
    elif p.case_id:
        raise ApiError("VALIDATION_ERROR", "params.case_id is only valid for incident reports")
    row = svc.create_report_row(ctx.db, tenant_id=ctx.tenant_id, user_id=ctx.user_id, rtype=body.type, title=body.title, params=p)
    ctx.audit("report.create", f"report:{row.id}", {"type": body.type, "case_id": p.case_id, "tz": p.timezone})
    accepted = ReportAccepted(report_id=row.id, status_url=f"/v1/reports/{row.id}")
    idem_store(ctx, "report.create", key, h, 202, accepted.model_dump(mode="json"))
    background.add_task(svc.generate_report, row.id, ctx.tenant_id)  # after the request transaction commits
    return ok(ctx, accepted)


@router.get("/reports", response_model=Envelope[list[ReportSummary]])
def list_reports(ctx: RequestContext = Depends(current), type: str | None = None, limit: int = Query(100, ge=1, le=200)):  # noqa: A002
    ctx.require(Permission.REPORTS_READ, "reports")
    stmt = select(ReportRow).where(ReportRow.tenant_id == ctx.tenant_id)
    if type:
        stmt = stmt.where(ReportRow.type == type)
    rows = ctx.db.execute(stmt.order_by(ReportRow.created_at.desc(), ReportRow.id).limit(limit)).scalars().all()
    return ok(ctx, [svc.summary_out(r) for r in rows])


def _row(ctx: RequestContext, report_id: str) -> ReportRow:
    r = ctx.db.execute(select(ReportRow).where(ReportRow.tenant_id == ctx.tenant_id, ReportRow.id == report_id)).scalar_one_or_none()
    if r is None:
        raise not_found("report")
    return r


@router.get("/reports/{report_id}", response_model=Envelope[Report])
def get_report(report_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.REPORTS_READ, f"report:{report_id}")
    return ok(ctx, svc.report_out(_row(ctx, report_id)))


@router.get("/reports/{report_id}/export", dependencies=[Depends(limit("export"))])
def export_report(report_id: str, format: Literal["json", "csv", "html", "pdf"] = "json",  # noqa: A002
                  ctx: RequestContext = Depends(current)) -> Response:
    ctx.require(Permission.REPORTS_READ, f"report:{report_id}")
    r = _row(ctx, report_id)
    if r.status != "ready":
        raise ApiError("CONFLICT", f"report is {r.status}; export is available once it is ready")
    headers: dict[str, str] = {}
    if format == "pdf":  # the same print HTML, rendered by the WeasyPrint PDF service (TP_PDF_RENDERER_URL) or, where none is configured, a locked-down local Chromium; the report content hash still identifies what it was rendered from
        html_text, _m, _e = svc.export_html(svc.report_out(r), for_pdf=True)
        try:
            body, media, ext = pdf_render.render_pdf(html_text), "application/pdf", "pdf"
        except pdf_render.RendererUnavailable as exc:
            ctx.deferred_audits.append(dict(action="report.export", resource=f"report:{r.id}", result="failure", details={"format": "pdf", "reason": exc.reason, **({"trace": exc.trace} if exc.trace else {})}))
            where = f"{exc.reason}, renderer trace {exc.trace}" if exc.trace else exc.reason
            err = ApiError("RENDERER_UNAVAILABLE", f"PDF export is not available right now ({where}); the html, csv and json exports still work")
            err.headers["Retry-After"] = "30"
            raise err from None
        headers["X-Export-SHA256"] = hashlib.sha256(body).hexdigest()
    else:
        body, media, ext = svc.EXPORTERS[format](svc.report_out(r))
    ctx.audit("report.export", f"report:{r.id}", {"format": format, "content_hash": r.content_hash, "bytes": len(body)})
    disposition = "inline" if format == "html" else "attachment"
    return Response(content=body, media_type=media, headers={
        "Content-Disposition": f'{disposition}; filename="{r.id}.{ext}"', "X-Content-SHA256": r.content_hash or "", "Cache-Control": "no-store", **headers})


# ---------------------------------------------------------------- schedules


def _check_schedule(body: ScheduleCreate) -> None:
    reporting_calc.zone(body.timezone)
    bad = [r for r in body.recipients if not _EMAIL.match(r)]
    if bad:
        raise ApiError("VALIDATION_ERROR", "recipients must be email addresses")


def _sched(ctx: RequestContext, schedule_id: str, for_update: bool = False) -> ReportScheduleRow:
    stmt = select(ReportScheduleRow).where(ReportScheduleRow.tenant_id == ctx.tenant_id, ReportScheduleRow.id == schedule_id)
    s = ctx.db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()
    if s is None:
        raise not_found("report schedule")
    return s


@router.get("/report-schedules", response_model=Envelope[list[ReportSchedule]])
def list_schedules(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ALERTS_READ, "report_schedules")  # internal operations: staff roles, not the customer portal
    rows = ctx.db.execute(select(ReportScheduleRow).where(ReportScheduleRow.tenant_id == ctx.tenant_id)
                          .order_by(ReportScheduleRow.created_at.desc())).scalars().all()
    return ok(ctx, [svc.schedule_out(s) for s in rows])


@router.post("/report-schedules", response_model=Envelope[ReportSchedule], status_code=201)
def create_schedule(body: ScheduleCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.REPORT_SCHEDULES_MANAGE, "report_schedules")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump())
    cached = idem_lookup(ctx, "report_schedule.create", key, h)
    if cached is not None:
        return cached
    _check_schedule(body)
    now = utcnow()
    s = ReportScheduleRow(id=new_id("sch"), tenant_id=ctx.tenant_id, type=body.type, title=body.title.strip(), frequency=body.frequency,
                          window=body.window, timezone=body.timezone, recipients=sorted(set(body.recipients)), enabled=True,
                          next_run_at=svc.next_run(body.frequency, body.timezone, now), created_by=ctx.user_id, created_at=now)
    ctx.db.add(s)
    ctx.db.flush()
    ctx.audit("report_schedule.create", f"report_schedule:{s.id}", {"type": s.type, "frequency": s.frequency, "recipients": len(s.recipients)})
    idem_store(ctx, "report_schedule.create", key, h, 201, svc.schedule_out(s).model_dump(mode="json"))
    return ok(ctx, svc.schedule_out(s))


def _toggle(ctx: RequestContext, request: Request, schedule_id: str, enabled: bool) -> ReportSchedule | JSONResponse:
    ctx.require(Permission.REPORT_SCHEDULES_MANAGE, f"report_schedule:{schedule_id}")
    key = idempotency_key(request)
    assert key is not None
    scope = f"report_schedule.{'enable' if enabled else 'disable'}:{schedule_id}"
    h = request_hash({"id": schedule_id})
    cached = idem_lookup(ctx, scope, key, h)
    if cached is not None:
        return cached
    s = _sched(ctx, schedule_id, for_update=True)
    if s.enabled == enabled:
        raise ApiError("CONFLICT", "schedule is already " + ("enabled" if enabled else "disabled"))
    s.enabled = enabled
    if enabled:
        s.next_run_at = svc.next_run(s.frequency, s.timezone, utcnow())  # never "catch up" a backlog
    ctx.audit("report_schedule.enable" if enabled else "report_schedule.disable", f"report_schedule:{s.id}", {})
    ctx.db.flush()
    out = svc.schedule_out(s)
    idem_store(ctx, scope, key, h, 200, out.model_dump(mode="json"))
    return out


@router.post("/report-schedules/{schedule_id}/disable", response_model=Envelope[ReportSchedule])
def disable_schedule(schedule_id: str, request: Request, ctx: RequestContext = Depends(current)):
    out = _toggle(ctx, request, schedule_id, False)
    return out if isinstance(out, JSONResponse) else ok(ctx, out)


@router.post("/report-schedules/{schedule_id}/enable", response_model=Envelope[ReportSchedule])
def enable_schedule(schedule_id: str, request: Request, ctx: RequestContext = Depends(current)):
    out = _toggle(ctx, request, schedule_id, True)
    return out if isinstance(out, JSONResponse) else ok(ctx, out)


@router.post("/report-schedules/{schedule_id}/run-now", response_model=Envelope[ReportSchedule])
def run_now(schedule_id: str, request: Request, background: BackgroundTasks, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.REPORT_SCHEDULES_MANAGE, f"report_schedule:{schedule_id}")
    key = idempotency_key(request)
    assert key is not None
    scope = f"report_schedule.run_now:{schedule_id}"
    h = request_hash({"id": schedule_id})
    cached = idem_lookup(ctx, scope, key, h)
    if cached is not None:
        return cached  # replay: no second report
    s = _sched(ctx, schedule_id, for_update=True)
    row = svc.run_schedule_now(ctx.db, s, ctx.user_id, utcnow(), advance=False)
    ctx.audit("report_schedule.run_now", f"report_schedule:{s.id}", {"report_id": row.id, "recipients_stored_not_sent": len(s.recipients)})
    ctx.db.flush()
    idem_store(ctx, scope, key, h, 200, svc.schedule_out(s).model_dump(mode="json"))
    background.add_task(svc.generate_report, row.id, ctx.tenant_id)
    return ok(ctx, svc.schedule_out(s))
