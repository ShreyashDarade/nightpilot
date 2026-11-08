"""Case tasks (FR-011): who has to do what on a case, by when, and who finished it. Staff only (the customer portal never sees them).

Every create / assign / update / complete / cancel / reopen appends a case timeline event (actor, timestamp, before, after) and an audit event, so the case history says
exactly how the work went. A closed case takes no new or changed tasks: reopen the case first."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import CaseRow, CaseTaskRow
from triagepilot_api.routes.helpers import (
    get_or_404,
    idem_lookup,
    idem_store,
    idempotency_key,
    ok,
    request_hash,
    require_member,
)
from triagepilot_api.routes.work.cases import add_case_event

router = APIRouter(route_class=UnitOfWorkRoute, tags=["cases"])

MAX_TASKS_PER_CASE = 200


class CaseTask(BaseModel):
    id: str
    case_id: str
    title: str
    description: str | None = None
    assignee_id: str | None = None
    due_at: datetime | None = None
    status: Literal["open", "done", "cancelled"]
    overdue: bool  # open and past its due time
    created_by: str
    created_at: datetime
    updated_at: datetime
    completed_by: str | None = None
    completed_at: datetime | None = None
    completion_note: str | None = None


def _aware(v: datetime | None) -> datetime | None:
    if v is not None and v.tzinfo is None:
        raise ValueError("due_at must include a timezone (e.g. 2026-11-02T09:00:00Z)")
    return v


class TaskCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=5000)
    assignee_id: str | None = None
    due_at: datetime | None = None

    _tz = field_validator("due_at")(_aware)


class TaskPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=5000)
    assignee_id: str | None = None  # null = unassign
    due_at: datetime | None = None  # null = no due time
    status: Literal["open", "cancelled"] | None = None  # done is only reached through /complete

    _tz = field_validator("due_at")(_aware)


class TaskComplete(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str | None = Field(default=None, max_length=2000)


def _out(t: CaseTaskRow) -> CaseTask:
    now = utcnow()
    return CaseTask(id=t.id, case_id=t.case_id, title=t.title, description=t.description, assignee_id=t.assignee_id, due_at=t.due_at, status=t.status,  # type: ignore[arg-type]
                    overdue=bool(t.status == "open" and t.due_at is not None and t.due_at < now), created_by=t.created_by, created_at=t.created_at, updated_at=t.updated_at,
                    completed_by=t.completed_by, completed_at=t.completed_at, completion_note=t.completion_note)


def _iso(d: datetime | None) -> str | None:
    return d.isoformat().replace("+00:00", "Z") if d else None


def _snap(t: CaseTaskRow) -> dict[str, object]:
    return {"title": t.title, "assignee_id": t.assignee_id, "due_at": _iso(t.due_at), "status": t.status}


def _case(ctx: RequestContext, case_id: str, *, writable: bool = False) -> CaseRow:
    case = get_or_404(ctx.db, CaseRow, ctx, case_id, "case", for_update=writable)
    if writable and case.status == "closed":
        raise ApiError("CONFLICT", "this case is closed: reopen it before changing its tasks")
    return case


def _task(ctx: RequestContext, case_id: str, task_id: str, *, for_update: bool = False) -> CaseTaskRow:
    stmt = select(CaseTaskRow).where(CaseTaskRow.tenant_id == ctx.tenant_id, CaseTaskRow.case_id == case_id, CaseTaskRow.id == task_id)
    t = ctx.db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()
    if t is None:
        raise not_found("task")
    return t


@router.get("/cases/{case_id}/tasks", response_model=Envelope[list[CaseTask]])
def list_tasks(case_id: str, ctx: RequestContext = Depends(current), status: Literal["open", "done", "cancelled"] | None = None, assignee_id: str | None = Query(None, max_length=64),
               overdue: bool | None = None):
    ctx.require(Permission.ALERTS_READ, f"case:{case_id}")  # staff roles (the portal role has no alerts:read)
    _case(ctx, case_id)
    stmt = select(CaseTaskRow).where(CaseTaskRow.tenant_id == ctx.tenant_id, CaseTaskRow.case_id == case_id)
    if status:
        stmt = stmt.where(CaseTaskRow.status == status)
    if assignee_id:
        stmt = stmt.where(CaseTaskRow.assignee_id == assignee_id)
    rows = list(ctx.db.execute(stmt.order_by(CaseTaskRow.created_at, CaseTaskRow.id).limit(MAX_TASKS_PER_CASE)).scalars())
    out = [_out(t) for t in rows]
    if overdue is not None:
        out = [t for t in out if t.overdue == overdue]
    return ok(ctx, out)


@router.post("/cases/{case_id}/tasks", response_model=Envelope[CaseTask], status_code=201)
def create_task(case_id: str, body: TaskCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CASES_UPDATE, f"case:{case_id}")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash({"case": case_id, **body.model_dump(mode="json")})
    cached = idem_lookup(ctx, "case.task.create", key, h)
    if cached is not None:
        return cached
    case = _case(ctx, case_id, writable=True)
    require_member(ctx.db, ctx, body.assignee_id)
    count = len(list(ctx.db.execute(select(CaseTaskRow.id).where(CaseTaskRow.tenant_id == ctx.tenant_id, CaseTaskRow.case_id == case.id)).scalars()))
    if count >= MAX_TASKS_PER_CASE:
        raise ApiError("CONFLICT", f"a case holds at most {MAX_TASKS_PER_CASE} tasks")
    now = utcnow()
    t = CaseTaskRow(id=new_id("tsk"), tenant_id=ctx.tenant_id, case_id=case.id, title=body.title.strip(), description=(body.description or "").strip() or None,
                    assignee_id=body.assignee_id, due_at=body.due_at, status="open", created_by=ctx.user_id, created_at=now, updated_at=now)
    ctx.db.add(t)
    ctx.db.flush()
    case.updated_at = now
    add_case_event(ctx, case.id, "task_created", after={"task_id": t.id, **_snap(t)})
    ctx.audit("case.task.create", f"case:{case.id}", {"task_id": t.id, "assignee_id": t.assignee_id})
    out = _out(t)
    idem_store(ctx, "case.task.create", key, h, 201, out.model_dump(mode="json"))
    return ok(ctx, out)


@router.patch("/cases/{case_id}/tasks/{task_id}", response_model=Envelope[CaseTask])
def update_task(case_id: str, task_id: str, body: TaskPatch, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CASES_UPDATE, f"case:{case_id}")
    fields = body.model_fields_set
    if not fields:
        raise ApiError("VALIDATION_ERROR", "no changes supplied")
    case = _case(ctx, case_id, writable=True)
    t = _task(ctx, case_id, task_id, for_update=True)
    if t.status == "done" and fields != {"status"}:
        raise ApiError("CONFLICT", "a completed task cannot be edited (reopen it first)")
    before = _snap(t)
    if "assignee_id" in fields:
        require_member(ctx.db, ctx, body.assignee_id)
    if body.status == "open" and t.status == "done":  # reopen a finished task
        t.completed_by = t.completed_at = t.completion_note = None
    if "title" in fields and body.title is not None:
        t.title = body.title.strip()
    if "description" in fields:
        t.description = (body.description or "").strip() or None
    if "assignee_id" in fields:
        t.assignee_id = body.assignee_id
    if "due_at" in fields:
        t.due_at = body.due_at
    prior_status = t.status
    if body.status is not None:
        t.status = body.status
    after = _snap(t)
    changed_before = {k: v for k, v in before.items() if after[k] != v}
    changed_after = {k: v for k, v in after.items() if before[k] != v}
    if not changed_after and not (prior_status == "done" and body.status == "open"):
        return ok(ctx, _out(t))
    now = utcnow()
    t.updated_at = now
    case.updated_at = now
    if "status" in changed_after:
        kind = "task_cancelled" if t.status == "cancelled" else "task_reopened"
    elif "assignee_id" in changed_after:
        kind = "task_assigned"
    else:
        kind = "task_updated"
    add_case_event(ctx, case.id, kind, before={"task_id": t.id, **changed_before}, after={"task_id": t.id, **changed_after})
    ctx.audit(f"case.task.{kind.removeprefix('task_')}", f"case:{case.id}", {"task_id": t.id, "before": changed_before, "after": changed_after})
    ctx.db.flush()
    return ok(ctx, _out(t))


@router.post("/cases/{case_id}/tasks/{task_id}/complete", response_model=Envelope[CaseTask])
def complete_task(case_id: str, task_id: str, body: TaskComplete | None = None, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CASES_UPDATE, f"case:{case_id}")
    case = _case(ctx, case_id, writable=True)
    t = _task(ctx, case_id, task_id, for_update=True)
    if t.status != "open":
        raise ApiError("CONFLICT", f"this task is already {t.status}")
    now = utcnow()
    note = ((body.note if body else None) or "").strip() or None
    before = _snap(t)
    t.status, t.completed_by, t.completed_at, t.completion_note, t.updated_at = "done", ctx.user_id, now, note, now
    case.updated_at = now
    add_case_event(ctx, case.id, "task_completed", before={"task_id": t.id, "status": before["status"]},
                   after={"task_id": t.id, "status": "done", "completed_by": ctx.user_id, "late": bool(t.due_at and now > t.due_at)}, body=note)
    ctx.audit("case.task.complete", f"case:{case.id}", {"task_id": t.id, "late": bool(t.due_at and now > t.due_at)})
    ctx.db.flush()
    return ok(ctx, _out(t))
