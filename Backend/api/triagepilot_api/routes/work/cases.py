from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.cases import (
    ALLOWED_TRANSITIONS,
    InvalidTransition,
    check_transition,
    diff,
    event_type_for_changes,
    is_reopen,
    needs_reason,
    sla_due,
)
from triagepilot.reporting import build_export_bundle
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.core.serializers import (
    action_out,
    alert_detail,
    case_event_out,
    case_out,
    case_summaries,
    evidence_out,
    run_out,
)
from triagepilot_api.db.models import (
    ActionRequestRow,
    AlertRow,
    AuditHeadRow,
    CaseAlertRow,
    CaseEventRow,
    CaseRow,
    CaseTaskRow,
    EvidenceRow,
    InvestigationRunRow,
    RawEventRow,
    RunEvidenceRow,
)
from triagepilot_api.detection.incidents import close_resolved_incidents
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
    require_member,
)
from triagepilot_api.work import ticketing as ticketing_runtime
from triagepilot_schemas import Case, CaseCreate, CaseEvent, CaseStatus, CaseSummary, Priority

_PORTAL_EVENTS = {"created", "status_changed", "severity_changed", "comment"}  # what a customer sees on the timeline

router = APIRouter(route_class=UnitOfWorkRoute, tags=["cases"])
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def add_case_event(
    ctx: RequestContext, case_id: str, event_type: str, *, before: dict | None = None, after: dict | None = None,
    body: str | None = None, reason: str | None = None, actor: str | None = None,
) -> CaseEventRow:
    row = CaseEventRow(
        id=new_id("cev"), tenant_id=ctx.tenant_id, case_id=case_id, event_type=event_type, actor=actor or ctx.user_id,
        timestamp=utcnow(), before=before, after=after, body=body, reason=reason,
    )
    ctx.db.add(row)
    ctx.db.flush()
    return row


class CasePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: CaseStatus | None = None
    severity: Priority | None = None
    owner_id: str | None = None
    closure_reason: str | None = Field(default=None, max_length=2000)
    reason: str | None = Field(default=None, max_length=2000)  # why: required to close, to reopen and to change the severity; recorded on every change that gives one


class CommentBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: str = Field(min_length=1, max_length=5000)


@router.get("/cases", response_model=Envelope[list[CaseSummary]])
def list_cases(
    ctx: RequestContext = Depends(current), status: CaseStatus | None = None, severity: Priority | None = None,
    owner: str | None = None, limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: Cursor = None,
):
    ctx.require(Permission.CASES_READ, "cases")
    portal = ctx.role == "customer_viewer"
    off = decode_cursor(cursor)
    stmt = select(CaseRow).where(CaseRow.tenant_id == ctx.tenant_id)
    if status:
        stmt = stmt.where(CaseRow.status == status.value)
    if severity:
        stmt = stmt.where(CaseRow.severity == severity.value)
    if owner:
        stmt = stmt.where(CaseRow.owner_id == owner)
    rows = ctx.db.execute(stmt.order_by(CaseRow.updated_at.desc(), CaseRow.id).offset(off).limit(limit + 1)).scalars().all()
    page, nxt = paginate(list(rows), off, limit)
    outs = case_summaries(ctx.db, page)
    if portal:
        outs = [o.model_copy(update={"alert_ids": []}) for o in outs]
    return ok(ctx, outs, nxt)


@router.post("/cases", response_model=Envelope[Case], status_code=201)
def create_case(body: CaseCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CASES_CREATE, "cases")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump(mode="json"))
    cached = idem_lookup(ctx, "case.create", key, h)
    if cached is not None:
        return cached
    require_member(ctx.db, ctx, body.owner_id)
    alerts: list[AlertRow] = []
    for aid in dict.fromkeys(body.alert_ids):
        a = ctx.db.execute(select(AlertRow).where(AlertRow.id == aid, AlertRow.tenant_id == ctx.tenant_id).with_for_update()).scalar_one_or_none()
        if a is None:
            raise not_found("alert")
        alerts.append(a)
    now = utcnow()
    case = CaseRow(
        id=new_id("case"), tenant_id=ctx.tenant_id, title=body.title.strip()[:400], severity=body.severity.value,
        status="open", owner_id=body.owner_id, sla_due_at=sla_due(body.severity.value, now),
        tags=[t.strip()[:64] for t in body.tags][:20], version=1, created_at=now, updated_at=now,
    )
    ctx.db.add(case)
    ctx.db.flush()
    add_case_event(ctx, case.id, "created", after={"title": case.title, "severity": case.severity, "status": "open",
                                                   "owner_id": case.owner_id})
    for a in alerts:
        ctx.db.add(CaseAlertRow(tenant_id=ctx.tenant_id, case_id=case.id, alert_id=a.id))
        before_status = a.status
        a.case_id = case.id
        a.status = "escalated"
        a.updated_at = now
        add_case_event(ctx, case.id, "alert_linked", before={"alert_status": before_status},
                       after={"alert_id": a.id, "alert_status": "escalated"})
    ctx.audit("case.create", f"case:{case.id}", {"alert_ids": [a.id for a in alerts], "severity": case.severity})
    ticketing_runtime.on_case_created(ctx.db, ctx.tenant_id, case)  # Jira/ServiceNow: queue the ticket in this transaction (outbox)
    ctx.db.flush()
    data = case_out(ctx.db, case)
    idem_store(ctx, "case.create", key, h, 201, data.model_dump(mode="json"))
    return ok(ctx, data)


@router.get("/cases/{case_id}", response_model=Envelope[Case])
def get_case(case_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CASES_READ, f"case:{case_id}")
    out = case_out(ctx.db, get_or_404(ctx.db, CaseRow, ctx, case_id, "case"))
    if ctx.role == "customer_viewer":  # the customer sees the case and what was said on it, not the analysts' evidence or response internals
        out = out.model_copy(update={"evidence_ids": [], "action_request_ids": [], "alert_ids": [], "timeline": [e for e in out.timeline if e.event_type in _PORTAL_EVENTS]})
    return ok(ctx, out)


def _iso(d: Any) -> str | None:  # noqa: ANN401
    return d.isoformat().replace("+00:00", "Z") if d is not None else None


@router.patch("/cases/{case_id}", response_model=Envelope[Case])
def patch_case(case_id: str, body: CasePatch, ctx: RequestContext = Depends(current)):
    """FR-011: every change appends ONE timeline event with actor, timestamp, before, after and the reason given. A reason is mandatory for the moves that change a case's
    standing (closing, reopening, a severity change); a severity change recalculates the SLA from the case's creation, a reopen starts a fresh SLA clock."""
    ctx.require(Permission.CASES_UPDATE, f"case:{case_id}")
    case = get_or_404(ctx.db, CaseRow, ctx, case_id, "case", for_update=True)
    fields = body.model_fields_set
    if not fields:
        raise ApiError("VALIDATION_ERROR", "no changes supplied")
    reason = (body.reason or "").strip() or None
    closure = (body.closure_reason or "").strip() or None
    now = utcnow()
    before = {"status": case.status, "severity": case.severity, "owner_id": case.owner_id, "closure_reason": case.closure_reason, "sla_due_at": _iso(case.sla_due_at)}
    after = dict(before)
    reopen = False
    new_status = body.status.value if body.status is not None else case.status
    if new_status != case.status:
        reopen = is_reopen(case.status, new_status)
        if new_status in ALLOWED_TRANSITIONS.get(case.status, set()) and needs_reason(case.status, new_status) and not (reason or closure or (new_status == "closed" and case.closure_reason)):
            raise ApiError("VALIDATION_ERROR", "a reason is required to reopen a case" if reopen else "a reason is required to close a case")  # 422 first: a missing reason is a request problem
        try:
            check_transition(case.status, new_status, (closure or reason or case.closure_reason) if new_status == "closed" else None)
        except InvalidTransition as exc:
            raise ApiError("CONFLICT", exc.message) from exc
        after["status"] = new_status
        if new_status == "closed":
            after["closure_reason"] = closure or reason
        elif reopen:
            after["closure_reason"] = None  # (the closure stays on the timeline; the case is open again)
    elif body.closure_reason is not None:
        after["closure_reason"] = closure
    if body.severity is not None and body.severity.value != case.severity:
        if not reason:
            raise ApiError("VALIDATION_ERROR", "a reason is required to change the severity")
        after["severity"] = body.severity.value
        after["sla_due_at"] = _iso(sla_due(after["severity"], case.created_at))  # the clock is recalculated for the new severity
    if reopen:
        after["sla_due_at"] = _iso(sla_due(after["severity"], now))  # reopened: the SLA starts again
    if "owner_id" in fields and body.owner_id != case.owner_id:
        require_member(ctx.db, ctx, body.owner_id)
        after["owner_id"] = body.owner_id
    changed_before, changed_after = diff(before, after)
    if not changed_after:
        return ok(ctx, case_out(ctx.db, case))
    case.status, case.severity, case.owner_id, case.closure_reason = after["status"], after["severity"], after["owner_id"], after["closure_reason"]
    if "sla_due_at" in changed_after:
        case.sla_due_at = sla_due(case.severity, now if reopen else case.created_at)
    case.version += 1
    case.updated_at = now
    open_tasks = 0
    if "status" in changed_after and case.status == "closed":
        open_tasks = len(list(ctx.db.execute(select(CaseTaskRow.id).where(CaseTaskRow.tenant_id == ctx.tenant_id, CaseTaskRow.case_id == case.id, CaseTaskRow.status == "open")).scalars()))
    ev = add_case_event(ctx, case.id, event_type_for_changes(set(changed_after), reopen=reopen), before=changed_before, after=changed_after,
                        reason=reason or (after.get("closure_reason") if "closure_reason" in changed_after else None),
                        body=f"closed with {open_tasks} open task(s)" if open_tasks else None)
    ticketing_runtime.on_case_updated(ctx.db, ctx.tenant_id, case, changed_before, changed_after, ev.id)  # escalation ticket / update comments / close
    if "status" in changed_after and case.status == "closed":
        for a in ctx.db.execute(select(AlertRow).where(AlertRow.tenant_id == ctx.tenant_id, AlertRow.case_id == case.id)).scalars():
            a.status, a.updated_at = "closed", case.updated_at
    elif reopen:  # the alerts the closure closed are being worked again
        for a in ctx.db.execute(select(AlertRow).where(AlertRow.tenant_id == ctx.tenant_id, AlertRow.case_id == case.id, AlertRow.status == "closed")).scalars():
            a.status, a.updated_at = "triaging", case.updated_at
    ctx.audit("case.update", f"case:{case.id}", {"before": changed_before, "after": changed_after, "reason": reason, "reopen": reopen})
    if "status" in changed_after and case.status == "closed":
        ctx.db.flush()
        close_resolved_incidents(ctx.db, ctx.tenant_id, list(ctx.db.execute(select(CaseAlertRow.alert_id).where(
            CaseAlertRow.tenant_id == ctx.tenant_id, CaseAlertRow.case_id == case.id)).scalars()), correlation_id=ctx.request_id, actor=ctx.user_id)
    ctx.db.flush()
    return ok(ctx, case_out(ctx.db, case))


@router.post("/cases/{case_id}/comments", response_model=Envelope[CaseEvent], status_code=201)
def add_comment(case_id: str, body: CommentBody, ctx: RequestContext = Depends(current)):
    if ctx.role == "customer_viewer":
        from triagepilot_api.db.models import TenantPolicyRow

        policy = ctx.db.get(TenantPolicyRow, ctx.tenant_id)
        if not (policy and policy.portal_comments):  # comments are the tenant's choice; denial is audited like any other
            ctx.deferred_audits.append(dict(action="authz.denied", resource=f"case:{case_id}", result="denied", details={"permission": "portal_comments"}))
            raise ApiError("PERMISSION_DENIED", "Commenting is not enabled for your organization's portal")
    else:
        ctx.require(Permission.CASES_COMMENT, f"case:{case_id}")
    case = get_or_404(ctx.db, CaseRow, ctx, case_id, "case")
    text = _CTRL.sub("", body.body).strip()
    if not text:
        raise ApiError("VALIDATION_ERROR", "comment must not be empty")
    ev = add_case_event(ctx, case.id, "comment", body=text)
    case.updated_at = ev.timestamp
    ctx.audit("case.comment", f"case:{case.id}", {"length": len(text)})
    ticketing_runtime.on_case_comment(ctx.db, ctx.tenant_id, case, ev)  # copied to the ticket only when the connector has sync_comments on
    return ok(ctx, case_event_out(ev))


def task_list(ctx: RequestContext, case_id: str) -> list[Any]:
    from triagepilot_api.routes.work.case_tasks import _out as task_out

    rows = ctx.db.execute(select(CaseTaskRow).where(CaseTaskRow.tenant_id == ctx.tenant_id, CaseTaskRow.case_id == case_id).order_by(CaseTaskRow.created_at, CaseTaskRow.id)).scalars()
    return [task_out(t) for t in rows]


@router.get("/cases/{case_id}/export", dependencies=[Depends(limit("export"))])
def export_case(case_id: str, ctx: RequestContext = Depends(current)) -> dict[str, Any]:
    ctx.require(Permission.CASES_EXPORT, f"case:{case_id}")
    case = get_or_404(ctx.db, CaseRow, ctx, case_id, "case")
    alert_rows = ctx.db.execute(
        select(AlertRow).join(CaseAlertRow, CaseAlertRow.alert_id == AlertRow.id)
        .where(CaseAlertRow.tenant_id == ctx.tenant_id, CaseAlertRow.case_id == case.id, AlertRow.tenant_id == ctx.tenant_id)
    ).scalars().all()
    alert_ids = [a.id for a in alert_rows]
    runs = ctx.db.execute(
        select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == ctx.tenant_id, InvestigationRunRow.alert_id.in_(alert_ids or ["-"]))
    ).scalars().all()
    actions = ctx.db.execute(
        select(ActionRequestRow).where(ActionRequestRow.tenant_id == ctx.tenant_id, ActionRequestRow.case_id == case.id)
    ).scalars().all()
    ev_ids: set[str] = set()
    ev_rows = list(ctx.db.execute(
        select(EvidenceRow).where(EvidenceRow.tenant_id == ctx.tenant_id, EvidenceRow.alert_id.in_(alert_ids or ["-"]))
    ).scalars())
    ev_ids.update(e.id for e in ev_rows)
    run_ev = ctx.db.execute(
        select(EvidenceRow).join(RunEvidenceRow, RunEvidenceRow.evidence_id == EvidenceRow.id)
        .where(RunEvidenceRow.tenant_id == ctx.tenant_id, RunEvidenceRow.run_id.in_([r.id for r in runs] or ["-"]),
               EvidenceRow.tenant_id == ctx.tenant_id)
    ).scalars().all()
    for e in run_ev:
        if e.id not in ev_ids:
            ev_rows.append(e)
            ev_ids.add(e.id)
    cited = {i for a in actions for i in a.evidence_ids}  # evidence an action request cites...
    for r in runs:  # ...and evidence a run's claims cite (it may not be linked to the case's alerts, but it is part of what the case rests on)
        for claim in ((r.result or {}).get("claims") or []):
            cited.update(str(i) for i in (claim.get("evidence_ids") or []))
    for e in ctx.db.execute(select(EvidenceRow).where(EvidenceRow.tenant_id == ctx.tenant_id, EvidenceRow.id.in_(list(cited) or ["-"]))).scalars():
        if e.id not in ev_ids:
            ev_rows.append(e)
            ev_ids.add(e.id)
    cited_by: dict[str, set[str]] = {}
    for a in actions:
        for i in a.evidence_ids:
            cited_by.setdefault(i, set()).add(f"action_request:{a.id}")
    for r in runs:
        for claim in ((r.result or {}).get("claims") or []):
            for i in claim.get("evidence_ids") or []:
                cited_by.setdefault(str(i), set()).add(f"run:{r.id}")
    raw_ids = sorted({e.raw_event_id for e in ev_rows if e.raw_event_id})
    raws = ctx.db.execute(select(RawEventRow).where(RawEventRow.tenant_id == ctx.tenant_id, RawEventRow.id.in_(raw_ids or ["-"]))).scalars().all()
    raw_by_id = {r.id: r for r in raws}
    evidence = []
    for e in ev_rows:
        d = evidence_out(e).model_dump(mode="json")
        raw = raw_by_id.get(e.raw_event_id or "")
        d["provenance_meta"] = {
            "raw_event_id": raw.id if raw else None, "raw_payload_sha256": raw.payload_hash if raw else None,
            "source": raw.source if raw else e.source_type,
            # always present (FR-004): when the record has no raw payload behind it, the time it was recorded here
            "received_at": (raw.received_at if raw else e.created_at).isoformat(), "received_at_basis": "raw_event" if raw else "evidence_recorded",
            "content_sha256": e.hash, "retention_class": raw.retention_class if raw else None, "cited_by": sorted(cited_by.get(e.id, [])),
        }
        evidence.append(d)
    head = ctx.db.get(AuditHeadRow, ctx.tenant_id)
    bundle = build_export_bundle(
        tenant_id=ctx.tenant_id, exported_by=ctx.user_id,
        case=case_out(ctx.db, case).model_dump(mode="json"),
        alerts=[alert_detail(ctx.db, a).model_dump(mode="json") for a in alert_rows],
        evidence=evidence,
        raw_events=[{"id": r.id, "source": r.source, "received_at": r.received_at.isoformat(), "payload_hash": r.payload_hash,
                     "payload_ref": r.payload_ref, "retention_class": r.retention_class, "parser_version": r.parser_version}
                    for r in raws],
        actions=[action_out(a).model_dump(mode="json") for a in actions],
        runs=[run_out(ctx.db, r).model_dump(mode="json") for r in runs],
        audit_head_hash=head.last_hash if head else None,
        extra_sections={"tasks": [t.model_dump(mode="json") for t in task_list(ctx, case.id)]},
    )
    ctx.audit("case.export", f"case:{case.id}", {"manifest_sha256": bundle["manifest_sha256"], "evidence": len(evidence)})
    return ok(ctx, bundle)
