from __future__ import annotations

import json
import time
from collections.abc import Iterator
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import AcceptedJob, Envelope
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.serializers import evidence_out, run_out, run_summary
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import (
    AlertRow,
    EvidenceRow,
    InvestigationRunRow,
    RunEvidenceRow,
    RunFeedbackRow,
)
from triagepilot_api.investigations import runs
from triagepilot_api.routes.helpers import MAX_LIMIT, Cursor, decode_cursor, get_or_404, ok, paginate
from triagepilot_schemas import InvestigationRun, InvestigationRunSummary

router = APIRouter(route_class=UnitOfWorkRoute, tags=["investigations"])


class StartBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    template: str | None = None


class FeedbackBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rating: Literal["useful", "incorrect", "incomplete", "unsafe"]
    categories: list[str] = Field(default_factory=list, max_length=20)
    note: str | None = Field(default=None, max_length=2000)


class Ok(BaseModel):
    ok: bool = True


@router.post("/alerts/{alert_id}/investigations", response_model=Envelope[AcceptedJob], status_code=202)
def start_investigation(alert_id: str, background: BackgroundTasks, body: StartBody | None = None,
                        ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INVESTIGATIONS_START, f"alert:{alert_id}")
    alert = get_or_404(ctx.db, AlertRow, ctx, alert_id, "alert", for_update=True)
    template = (body.template if body and body.template else "default_triage")
    if template not in runs.TEMPLATES:
        raise ApiError("VALIDATION_ERROR", f"unknown template; choose one of {sorted(runs.TEMPLATES)}")
    run = runs.create_run(
        ctx.db, tenant_id=ctx.tenant_id, alert=alert, user_id=ctx.user_id, template=template,
        correlation_id=ctx.request_id, source_ip=ctx.source_ip,
    )
    # Dispatched only after the request transaction commits (UnitOfWorkRoute) - never inside it.
    background.add_task(runs.submit, run.id, ctx.tenant_id)
    return ok(ctx, AcceptedJob(run_id=run.id, status_url=f"/v1/investigations/{run.id}", status="queued",
                               budget=run.budget, template=template))


@router.get("/investigations", response_model=Envelope[list[InvestigationRunSummary]])
def list_runs(
    ctx: RequestContext = Depends(current), alert_id: str | None = None, status: str | None = None,
    limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: Cursor = None,
):
    ctx.require(Permission.INVESTIGATIONS_READ, "investigations")
    off = decode_cursor(cursor)
    stmt = select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == ctx.tenant_id)
    if alert_id:
        stmt = stmt.where(InvestigationRunRow.alert_id == alert_id)
    if status:
        stmt = stmt.where(InvestigationRunRow.status == status)
    rows = ctx.db.execute(stmt.order_by(InvestigationRunRow.created_at.desc(), InvestigationRunRow.id).offset(off).limit(limit + 1)).scalars().all()
    page, nxt = paginate(list(rows), off, limit)
    return ok(ctx, [run_summary(r) for r in page], nxt)


@router.get("/investigations/{run_id}", response_model=Envelope[InvestigationRun])
def get_run(run_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INVESTIGATIONS_READ, f"run:{run_id}")
    row = get_or_404(ctx.db, InvestigationRunRow, ctx, run_id, "investigation run")
    return ok(ctx, run_out(ctx.db, row))


@router.post("/investigations/{run_id}/cancel", response_model=Envelope[InvestigationRun])
def cancel_run(run_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INVESTIGATIONS_CANCEL, f"run:{run_id}")
    row = get_or_404(ctx.db, InvestigationRunRow, ctx, run_id, "investigation run", for_update=True)
    if row.status in runs.TERMINAL:
        raise ApiError("CONFLICT", f"run is already {row.status}")
    runs.request_cancel(ctx.db, row)
    ctx.audit("investigation.cancel", f"run:{row.id}", {"alert_id": row.alert_id})
    ctx.db.flush()
    return ok(ctx, run_out(ctx.db, row))


@router.post("/investigations/{run_id}/feedback", response_model=Envelope[Ok])
def feedback(run_id: str, body: FeedbackBody, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INVESTIGATIONS_FEEDBACK, f"run:{run_id}")
    row = get_or_404(ctx.db, InvestigationRunRow, ctx, run_id, "investigation run")
    ctx.db.add(RunFeedbackRow(
        tenant_id=ctx.tenant_id, run_id=row.id, user_id=ctx.user_id, rating=body.rating,
        categories=[c.strip()[:64] for c in body.categories], note=body.note, prompt_version=row.prompt_version,
        model_policy=row.model_policy, created_at=utcnow(),
    ))
    ctx.audit("investigation.feedback", f"run:{row.id}", {"rating": body.rating, "categories": body.categories})
    return ok(ctx, Ok())


# ---------------------------------------------------------------- SSE


def _sse(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


def _stream(tenant_id: str, run_id: str, poll_s: float = 0.4, max_s: float = 300.0) -> Iterator[str]:
    """Polls the run record (own short sessions, tenant bound) and emits step/evidence/finding/status events."""
    sent_steps: dict[int, str] = {}
    sent_evidence: set[str] = set()
    last_status: str | None = None
    sent_findings = False
    deadline = time.monotonic() + max_s
    while time.monotonic() < deadline:
        with tenant_session(tenant_id, read_only=True) as db:
            run = db.execute(
                select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.id == run_id)
            ).scalar_one_or_none()
            if run is None:
                yield _sse("status", {"status": "not_found"})
                return
            steps = list(run.steps)
            ev_rows = db.execute(
                select(EvidenceRow).join(RunEvidenceRow, RunEvidenceRow.evidence_id == EvidenceRow.id)
                .where(RunEvidenceRow.tenant_id == tenant_id, RunEvidenceRow.run_id == run_id, EvidenceRow.tenant_id == tenant_id)
                .order_by(RunEvidenceRow.id)
            ).scalars().all()
            evs = [evidence_out(e).model_dump(mode="json") for e in ev_rows]
            status, result = run.status, run.result
        if status != last_status and last_status is None:
            yield _sse("status", {"status": status})
            last_status = status
        for s in steps:
            sig = json.dumps(s, sort_keys=True, default=str)
            if sent_steps.get(s["index"]) != sig:
                sent_steps[s["index"]] = sig
                yield _sse("step", s)
        for e in evs:
            if e["id"] not in sent_evidence:
                sent_evidence.add(e["id"])
                yield _sse("evidence", e)
        if status in runs.TERMINAL:
            if result and not sent_findings:
                sent_findings = True
                for i, claim in enumerate(result.get("claims", [])):
                    yield _sse("finding", {"index": i, **claim})
            yield _sse("status", {"status": status, "verdict": result.get("verdict") if result else None})
            return
        if status != last_status:
            yield _sse("status", {"status": status})
            last_status = status
        yield ": keepalive\n\n"
        time.sleep(poll_s)
    yield _sse("status", {"status": "stream_timeout"})


@router.get("/investigations/{run_id}/stream")
def stream_run(run_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INVESTIGATIONS_READ, f"run:{run_id}")
    get_or_404(ctx.db, InvestigationRunRow, ctx, run_id, "investigation run")  # 404 for other tenants
    return StreamingResponse(
        _stream(ctx.tenant_id, run_id), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
