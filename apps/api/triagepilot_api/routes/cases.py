from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from tp_authz import Permission
from tp_cases import InvalidTransition, check_transition, diff, event_type_for_changes, sla_due
from tp_reporting import build_export_bundle
from tp_telemetry import new_id, utcnow
from triagepilot_schemas import Case, CaseCreate, CaseEvent, CaseStatus, CaseSummary, Priority

from ..context import RequestContext, UnitOfWorkRoute, current
from ..db.models import (
    ActionRequestRow,
    AlertRow,
    AuditHeadRow,
    CaseAlertRow,
    CaseEventRow,
    CaseRow,
    EvidenceRow,
    InvestigationRunRow,
    RawEventRow,
    RunEvidenceRow,
)
from ..envelope import Envelope
from ..errors import ApiError, not_found
from ..incidents import close_resolved_incidents
from ..ratelimit import limit
from ..serializers import (
    action_out,
    alert_detail,
    case_event_out,
    case_out,
    case_summary,
    evidence_out,
    run_out,
)
from .common import (
    MAX_LIMIT,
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


class CommentBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: str = Field(min_length=1, max_length=5000)


@router.get("/cases", response_model=Envelope[list[CaseSummary]])
def list_cases(
    ctx: RequestContext = Depends(current), status: CaseStatus | None = None, severity: Priority | None = None,
    owner: str | None = None, limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: str | None = None,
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
    outs = [case_summary(ctx.db, r) for r in page]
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


@router.patch("/cases/{case_id}", response_model=Envelope[Case])
def patch_case(case_id: str, body: CasePatch, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.CASES_UPDATE, f"case:{case_id}")
    case = get_or_404(ctx.db, CaseRow, ctx, case_id, "case", for_update=True)
    fields = body.model_fields_set
    if not fields:
        raise ApiError("VALIDATION_ERROR", "no changes supplied")
    before = {"status": case.status, "severity": case.severity, "owner_id": case.owner_id, "closure_reason": case.closure_reason}
    after = dict(before)
    if body.status is not None:
        try:
            check_transition(case.status, body.status.value, body.closure_reason or case.closure_reason)
        except InvalidTransition as exc:
            raise ApiError("CONFLICT", exc.message) from exc
        after["status"] = body.status.value
    if body.severity is not None:
        after["severity"] = body.severity.value
    if "owner_id" in fields:
        require_member(ctx.db, ctx, body.owner_id)
        after["owner_id"] = body.owner_id
    if body.closure_reason is not None:
        after["closure_reason"] = body.closure_reason.strip() or None
    changed_before, changed_after = diff(before, after)
    if not changed_after:
        return ok(ctx, case_out(ctx.db, case))
    case.status, case.severity, case.owner_id, case.closure_reason = (
        after["status"], after["severity"], after["owner_id"], after["closure_reason"])
    if "severity" in changed_after:
        case.sla_due_at = sla_due(case.severity, case.created_at)
    case.version += 1
    case.updated_at = utcnow()
    add_case_event(ctx, case.id, event_type_for_changes(set(changed_after)), before=changed_before, after=changed_after,
                   reason=after.get("closure_reason") if "closure_reason" in changed_after else None)
    if "status" in changed_after and case.status == "closed":
        for a in ctx.db.execute(select(AlertRow).where(AlertRow.tenant_id == ctx.tenant_id, AlertRow.case_id == case.id)).scalars():
            a.status, a.updated_at = "closed", case.updated_at
    ctx.audit("case.update", f"case:{case.id}", {"before": changed_before, "after": changed_after})
    if "status" in changed_after and case.status == "closed":
        ctx.db.flush()
        close_resolved_incidents(ctx.db, ctx.tenant_id, list(ctx.db.execute(select(CaseAlertRow.alert_id).where(
            CaseAlertRow.tenant_id == ctx.tenant_id, CaseAlertRow.case_id == case.id)).scalars()), correlation_id=ctx.request_id, actor=ctx.user_id)
    ctx.db.flush()
    return ok(ctx, case_out(ctx.db, case))


@router.post("/cases/{case_id}/comments", response_model=Envelope[CaseEvent], status_code=201)
def add_comment(case_id: str, body: CommentBody, ctx: RequestContext = Depends(current)):
    if ctx.role == "customer_viewer":
        from ..db.models import TenantPolicyRow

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
    return ok(ctx, case_event_out(ev))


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
    cited = {i for a in actions for i in a.evidence_ids}
    for e in ctx.db.execute(select(EvidenceRow).where(EvidenceRow.tenant_id == ctx.tenant_id, EvidenceRow.id.in_(list(cited) or ["-"]))).scalars():
        if e.id not in ev_ids:
            ev_rows.append(e)
            ev_ids.add(e.id)
    raw_ids = sorted({e.raw_event_id for e in ev_rows if e.raw_event_id})
    raws = ctx.db.execute(select(RawEventRow).where(RawEventRow.tenant_id == ctx.tenant_id, RawEventRow.id.in_(raw_ids or ["-"]))).scalars().all()
    raw_by_id = {r.id: r for r in raws}
    evidence = []
    for e in ev_rows:
        d = evidence_out(e).model_dump(mode="json")
        raw = raw_by_id.get(e.raw_event_id or "")
        d["provenance_meta"] = {
            "raw_event_id": raw.id if raw else None, "raw_payload_sha256": raw.payload_hash if raw else None,
            "source": raw.source if raw else e.source_type, "received_at": raw.received_at.isoformat() if raw else None,
            "content_sha256": e.hash,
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
    )
    ctx.audit("case.export", f"case:{case.id}", {"manifest_sha256": bundle["manifest_sha256"], "evidence": len(evidence)})
    return ok(ctx, bundle)
