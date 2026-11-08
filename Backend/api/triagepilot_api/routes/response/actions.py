"""Approval-gated response actions (FR-012). Create never executes; execute re-verifies from stored state."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from triagepilot.actions import (
    ACTION_POLICY_VERSION,
    ActionState,
    PolicyViolation,
    check_approval,
    check_executable,
    check_proposal,
    expiry_for,
    required_approvals,
)
from triagepilot.authz import Permission
from triagepilot.connectors import ResponseError, TargetError, validate_target
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, check_reauth, current
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.serializers import action_out, people_for
from triagepilot_api.db.detector_models import AgentRow
from triagepilot_api.db.models import (
    ActionRequestRow,
    CaseRow,
    ConnectorRow,
    EvidenceRow,
    InvestigationRunRow,
)
from triagepilot_api.response import action_bridge, wazuh_runtime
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
from triagepilot_api.routes.work.cases import add_case_event
from triagepilot_api.work import notifications
from triagepilot_api.work import ticketing as ticketing_runtime
from triagepilot_schemas import ActionRequest, ActionRequestCreate, ActionStatus, ActionType

router = APIRouter(route_class=UnitOfWorkRoute, tags=["actions"])


class ApprovalBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "reject"]
    reason: str = Field(min_length=3, max_length=1000)


class DryRunResult(BaseModel):
    expected_effect: str
    target_scope: str
    warnings: list[str]


def _state(r: ActionRequestRow) -> ActionState:
    return ActionState(
        id=r.id, tenant_id=r.tenant_id, action_type=r.action_type, proposed_by=r.proposed_by, status=r.status,
        policy_version=r.policy_version, required_approvals=r.required_approvals, expires_at=r.expires_at,
        approvals=list(r.approvals),
    )


def _violation(ctx: RequestContext, rid: str, action: str, exc: PolicyViolation) -> ApiError:
    ctx.deferred_audits.append(dict(action=action, resource=f"action_request:{rid}", result="denied",
                                    details={"code": exc.code, "reason": exc.message}))
    return ApiError(exc.code, exc.message)


def _release_parent(ctx: RequestContext, case: CaseRow, body: ActionRequestCreate) -> ActionRequestRow:
    """The executed isolate_host action a release_host proposal refers to, after every check that makes the release meaningful (see the 409 messages)."""
    if not body.parent_action_id:
        raise ApiError("VALIDATION_ERROR", "release_host needs parent_action_id: the executed isolate_host action to release")
    parent = ctx.db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == ctx.tenant_id, ActionRequestRow.id == body.parent_action_id,
                                                           ActionRequestRow.case_id == case.id)).scalar_one_or_none()
    if parent is None:
        raise not_found("action request")
    if parent.action_type != ActionType.ISOLATE_HOST.value:
        raise ApiError("CONFLICT", "release is only available for isolate_host: Wazuh 4.12 has no undo route for block_ip or disable_account (their reversal is the manager's own timeout)")
    if parent.status != ActionStatus.EXECUTED.value:
        raise ApiError("CONFLICT", "only an executed isolate_host action can be released")
    if not (((parent.dispatch or {}).get("wazuh") or {}).get("sent")) or (parent.result or {}).get("connector") != "wazuh_response":
        raise ApiError("CONFLICT", "the action did not run through a Wazuh response connector, so there is no recorded command to reverse")
    if body.target.strip() != parent.target:
        raise ApiError("VALIDATION_ERROR", "target must be the host that was isolated")
    if (parent.result or {}).get("released_by_action_id"):
        raise ApiError("CONFLICT", "this host has already been released")
    now = utcnow()
    for rid, status, expires in ctx.db.execute(select(ActionRequestRow.id, ActionRequestRow.status, ActionRequestRow.expires_at).where(
            ActionRequestRow.tenant_id == ctx.tenant_id, ActionRequestRow.parent_action_id == parent.id, ActionRequestRow.action_type == ActionType.RELEASE_HOST.value)).all():
        if status in (ActionStatus.EXECUTING.value, ActionStatus.EXECUTED.value) or (status in (ActionStatus.PENDING_APPROVAL.value, ActionStatus.APPROVED.value) and expires > now):
            raise ApiError("CONFLICT", f"a release of this host is already in progress ({rid})")
    return parent


def _release_context(ctx: RequestContext, row: ActionRequestRow) -> tuple[ActionRequestRow, ConnectorRow]:
    """The action being released and the Wazuh connector that isolated the host: a release goes to the SAME connector, never to another one."""
    parent = ctx.db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == ctx.tenant_id, ActionRequestRow.id == row.parent_action_id).with_for_update()).scalar_one_or_none()
    if parent is None:
        raise not_found("action request")
    conn = ctx.db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == ctx.tenant_id, ConnectorRow.id == (parent.dispatch or {}).get("connector_id"))).scalar_one_or_none()
    if conn is None or conn.type != wazuh_runtime.TYPE:
        raise ApiError("CONNECTOR_UNAVAILABLE", "the Wazuh connector that isolated the host no longer exists; the action remains approved")
    if conn.paused:
        raise ApiError("CONNECTOR_UNAVAILABLE", "the response connector is paused; resume it to execute this action")
    return parent, conn


AGENT_ACTIONS = (ActionType.DISABLE_AGENT.value, ActionType.ENABLE_AGENT.value)


def _agent_target(ctx: RequestContext, target: str) -> str:
    """The id of the registered agent a disable_agent proposal names (id or name); there is nothing to disable for an unregistered one."""
    ref = target.strip()
    agent = ctx.db.execute(select(AgentRow).where(AgentRow.tenant_id == ctx.tenant_id, AgentRow.id == ref)).scalar_one_or_none() or ctx.db.execute(
        select(AgentRow).where(AgentRow.tenant_id == ctx.tenant_id, AgentRow.name == ref)).scalar_one_or_none()
    if agent is None:
        raise ApiError("VALIDATION_ERROR", "target must be a registered agent (id or name)")
    return agent.id


def _enable_parent(ctx: RequestContext, case: CaseRow, body: ActionRequestCreate) -> ActionRequestRow:
    """The executed disable_agent action an enable_agent proposal undoes (same rules as release_host for isolate_host)."""
    if not body.parent_action_id:
        raise ApiError("VALIDATION_ERROR", "enable_agent needs parent_action_id: the executed disable_agent action to undo")
    parent = ctx.db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == ctx.tenant_id, ActionRequestRow.id == body.parent_action_id,
                                                           ActionRequestRow.case_id == case.id)).scalar_one_or_none()
    if parent is None:
        raise not_found("action request")
    if parent.action_type != ActionType.DISABLE_AGENT.value:
        raise ApiError("CONFLICT", "enable_agent undoes a disable_agent action only")
    if parent.status != ActionStatus.EXECUTED.value:
        raise ApiError("CONFLICT", "only an executed disable_agent action can be undone")
    if body.target.strip() != parent.target:
        raise ApiError("VALIDATION_ERROR", "target must be the id of the agent that was disabled")
    if (parent.result or {}).get("undone_by_action_id"):
        raise ApiError("CONFLICT", "this agent has already been re-enabled by an undo action")
    now = utcnow()
    for rid, status, expires in ctx.db.execute(select(ActionRequestRow.id, ActionRequestRow.status, ActionRequestRow.expires_at).where(
            ActionRequestRow.tenant_id == ctx.tenant_id, ActionRequestRow.parent_action_id == parent.id, ActionRequestRow.action_type == ActionType.ENABLE_AGENT.value)).all():
        if status in (ActionStatus.EXECUTING.value, ActionStatus.EXECUTED.value) or (status in (ActionStatus.PENDING_APPROVAL.value, ActionStatus.APPROVED.value) and expires > now):
            raise ApiError("CONFLICT", f"an undo of this action is already in progress ({rid})")
    return parent


@router.post("/cases/{case_id}/action-requests", response_model=Envelope[ActionRequest], status_code=201)
def propose_action(case_id: str, body: ActionRequestCreate, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ACTIONS_PROPOSE, f"case:{case_id}")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump(mode="json"))
    cached = idem_lookup(ctx, f"action.create:{case_id}", key, h)
    if cached is not None:
        return cached
    case = get_or_404(ctx.db, CaseRow, ctx, case_id, "case")
    if case.status == "closed":
        raise ApiError("CONFLICT", "cannot propose actions on a closed case")
    parent: ActionRequestRow | None = None
    if body.action_type == ActionType.RELEASE_HOST:
        parent = _release_parent(ctx, case, body)
    elif body.action_type == ActionType.ENABLE_AGENT:
        parent = _enable_parent(ctx, case, body)
    elif body.parent_action_id:
        raise ApiError("VALIDATION_ERROR", "parent_action_id is only for release_host and enable_agent")
    try:
        check_proposal(ctx.role, body.action_type.value, body.evidence_ids)
        if parent is not None:
            target = parent.target
        elif body.action_type == ActionType.DISABLE_AGENT:
            target = _agent_target(ctx, body.target)
        else:
            target = validate_target(body.action_type.value, body.target)
    except PolicyViolation as exc:
        raise _violation(ctx, "-", "action_request.propose", exc) from exc
    except TargetError as exc:
        raise ApiError("VALIDATION_ERROR", str(exc)) from exc
    if body.evidence_ids:
        found = set(ctx.db.execute(
            select(EvidenceRow.id).where(EvidenceRow.tenant_id == ctx.tenant_id, EvidenceRow.id.in_(body.evidence_ids))
        ).scalars())
        if found != set(body.evidence_ids):
            raise ApiError("VALIDATION_ERROR", "one or more evidence_ids do not exist")
    if body.from_run_id:
        if ctx.db.execute(select(InvestigationRunRow.id).where(
            InvestigationRunRow.tenant_id == ctx.tenant_id, InvestigationRunRow.id == body.from_run_id
        )).first() is None:
            raise not_found("investigation run")
    now = utcnow()
    row = ActionRequestRow(
        id=new_id("act"), tenant_id=ctx.tenant_id, case_id=case.id, action_type=body.action_type.value, target=target,
        rationale=body.rationale.strip()[:2000], evidence_ids=list(body.evidence_ids), risk_level=body.risk_level.value,
        expected_effect=body.expected_effect.strip()[:1000], rollback=body.rollback, proposed_by=ctx.user_id,
        from_run_id=body.from_run_id, status=ActionStatus.PENDING_APPROVAL.value, policy_version=ACTION_POLICY_VERSION,
        required_approvals=required_approvals(body.action_type.value), approvals=[], expires_at=expiry_for(now),
        execution_key=new_id("exk"), version=1, created_at=now, parent_action_id=parent.id if parent is not None else None,
    )
    ctx.db.add(row)
    ctx.db.flush()
    add_case_event(ctx, case.id, "action_requested", after={"action_request_id": row.id, "action_type": row.action_type,
                                                            "target": row.target, "status": row.status})
    ctx.audit("action_request.create", f"action_request:{row.id}",
              {"action_type": row.action_type, "target": row.target, "case_id": case.id, "policy_version": row.policy_version})
    notifications.emit(ctx.db, ctx.tenant_id, "action.pending_approval", {
        "action_request_id": row.id, "case_id": case.id, "action_type": row.action_type, "target": row.target, "risk_level": row.risk_level,
        "proposed_by": row.proposed_by, "expires_at": row.expires_at.isoformat().replace("+00:00", "Z"), "path": f"/v1/cases/{case.id}"},
        dedup_key=f"action.pending_approval:{row.id}")
    out = action_out(row, ctx.db)
    idem_store(ctx, f"action.create:{case_id}", key, h, 201, out.model_dump(mode="json"))
    return ok(ctx, out)


@router.get("/action-requests", response_model=Envelope[list[ActionRequest]])
def list_actions(ctx: RequestContext = Depends(current), status: ActionStatus | None = None,
                 limit: int = Query(50, ge=1, le=MAX_LIMIT), cursor: Cursor = None):
    ctx.require(Permission.ACTIONS_READ, "action_requests")
    off = decode_cursor(cursor)
    stmt = select(ActionRequestRow).where(ActionRequestRow.tenant_id == ctx.tenant_id)
    rows = ctx.db.execute(stmt.order_by(ActionRequestRow.created_at.desc(), ActionRequestRow.id)).scalars().all()
    people = people_for(ctx.db, ctx.tenant_id, [r.proposed_by for r in rows])
    outs = [action_out(r, people=people) for r in rows]  # status may be derived "expired"
    if status:
        outs = [o for o in outs if o.status == status]
    page, nxt = paginate(outs[off: off + limit + 1], off, limit)
    return ok(ctx, page, nxt)


@router.post("/action-requests/{action_id}/approvals", response_model=Envelope[ActionRequest])
def decide(action_id: str, body: ApprovalBody, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ACTIONS_APPROVE, f"action_request:{action_id}")
    check_reauth(ctx, request, required=get_settings().require_reauth_for_approvals, resource=f"action_request:{action_id}")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash({"id": action_id, **body.model_dump()})
    cached = idem_lookup(ctx, f"action.approve:{action_id}", key, h)
    if cached is not None:
        return cached
    row = get_or_404(ctx.db, ActionRequestRow, ctx, action_id, "action request", for_update=True)
    now = utcnow()
    try:
        check_approval(_state(row), ctx.user_id, ctx.role, body.decision, now)
    except PolicyViolation as exc:
        raise _violation(ctx, row.id, f"action_request.{body.decision}", exc) from exc
    entry = {"approver": ctx.user_id, "approver_role": ctx.role, "decision": body.decision, "reason": body.reason.strip(),
             "at": now.isoformat().replace("+00:00", "Z")}
    row.approvals = [*row.approvals, entry]
    before = row.status
    if body.decision == "reject":
        row.status = ActionStatus.REJECTED.value
    elif len({a["approver"] for a in row.approvals if a["decision"] == "approve"}) >= row.required_approvals:
        row.status = ActionStatus.APPROVED.value
    row.version += 1
    add_case_event(ctx, row.case_id, f"action_{body.decision}d" if body.decision == "approve" else "action_rejected",
                   before={"status": before}, after={"status": row.status, "action_request_id": row.id}, reason=entry["reason"])
    ctx.audit(f"action_request.{body.decision}", f"action_request:{row.id}",
              {"before": before, "after": row.status, "policy_version": row.policy_version})
    ctx.db.flush()
    out = action_out(row, ctx.db)
    idem_store(ctx, f"action.approve:{action_id}", key, h, 200, out.model_dump(mode="json"))
    return ok(ctx, out)


_EFFECTS = {
    "isolate_host": "Host {t} would be cut off from the network except the management channel.",
    "disable_account": "Account {t} would be disabled and its active sessions revoked.",
    "block_ip": "Traffic to and from {t} would be blocked.",
    "disable_agent": "Agent {t} would be marked disabled in the agent registry, and nothing else would change.",
    "enable_agent": "Agent {t} would be marked enabled again in the agent registry, and nothing else would change.",
}


def _agent_row(ctx: RequestContext, agent_id: str, *, for_update: bool = False) -> AgentRow:
    stmt = select(AgentRow).where(AgentRow.tenant_id == ctx.tenant_id, AgentRow.id == agent_id)
    agent = ctx.db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()
    if agent is None:
        raise ApiError("CONFLICT", "the agent no longer exists in the agent registry")
    return agent


def _execute_agent_action(ctx: RequestContext, row: ActionRequestRow) -> None:
    """disable_agent / enable_agent: the whole effect is one flag of the registry row (``disabled`` and its reason), changed in this transaction. No connector, no other side effect."""
    agent = _agent_row(ctx, row.target, for_update=True)
    now = utcnow()
    if row.action_type == ActionType.DISABLE_AGENT.value:
        agent.disabled, agent.disabled_reason = True, f"disabled by approved action {row.id}"
        detail = "the agent was marked disabled in the registry; nothing else was changed"
    else:
        agent.disabled, agent.disabled_reason = False, None
        detail = "the agent was marked enabled in the registry; nothing else was changed"
        parent = ctx.db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == ctx.tenant_id, ActionRequestRow.id == row.parent_action_id).with_for_update()).scalar_one_or_none()
        if parent is not None:
            parent.result = {**(parent.result or {}), "undone_by_action_id": row.id, "undone_at": now.isoformat().replace("+00:00", "Z")}
            parent.version += 1
    row.status, row.executed_at, row.version = ActionStatus.EXECUTED.value, now, row.version + 1
    row.result = {"connector": "agent_registry", "simulated": False, "status": "succeeded", "confirmed": True, "awaiting_confirmation": False, "detail": detail, "agent_id": agent.id,
                  **({"undoes_action_id": row.parent_action_id} if row.parent_action_id else {})}
    add_case_event(ctx, row.case_id, "action_executed", before={"status": "approved"}, after={"status": "executed", "action_request_id": row.id, "simulated": False}, actor=ctx.user_id)
    ctx.audit("action_request.execute", f"action_request:{row.id}", {"action_type": row.action_type, "target": row.target, "outcome": "succeeded", "connector": "agent_registry"})
    ctx.db.flush()


def _describe(action_type: str, target: str, connector: Any) -> dict:  # noqa: ANN401 - ConnectorRow | None
    """A dry run for a connector that has no way to ask the target system (a signed bridge, or none configured): what the request says, and who decides the rest."""
    warnings = []
    if connector is None:
        warnings.append("No response connector is configured: executing this action will be refused until one is.")
        where = "no connector"
    else:
        where = f"the response bridge at {action_bridge.host_of((connector.config or {}).get('url'))}"
        warnings.append("The bridge decides what runs; the action is reported executed only after the bridge's signed callback.")
    if action_type == "isolate_host":
        warnings.append("Isolation interrupts user work and running jobs on the host.")
    effect = _EFFECTS.get(action_type, "The action would be carried out on the target.").format(t=target)
    return {"expected_effect": f"{effect} (sent to {where})", "target_scope": {"kind": action_type, "target": target, "count": 1}, "warnings": warnings}


@router.post("/action-requests/{action_id}/dry-run", response_model=Envelope[DryRunResult])
def dry_run(action_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ACTIONS_DRY_RUN, f"action_request:{action_id}")
    row = get_or_404(ctx.db, ActionRequestRow, ctx, action_id, "action request")
    if row.action_type in AGENT_ACTIONS:
        agent = _agent_row(ctx, row.target)
        what = "marked disabled" if row.action_type == ActionType.DISABLE_AGENT.value else "marked enabled again"
        ctx.audit("action_request.dry_run", f"action_request:{row.id}", {})
        undo = "Undo: a separate approved enable_agent action (parent_action_id = this action)." if row.action_type == ActionType.DISABLE_AGENT.value else "The agent may act again after this."
        return ok(ctx, DryRunResult(
            expected_effect=(f"Agent {agent.name} would be {what} in the agent registry (the flag 'disabled' and its reason). This is the only thing the action does: "
                             "no connector is called and nothing is executed on any host."),
            warnings=["Detectors and the agent runtime treat a disabled agent as not allowed to act; it takes effect for new activity only.", undo],
            target_scope=f"agent: {agent.id} (1 object)"))
    if row.action_type == ActionType.RELEASE_HOST.value:
        _parent, rel_conn = _release_context(ctx, row)
        try:
            result = wazuh_runtime.dry_run_release(ctx.db, rel_conn, row.target)
        except (TargetError, ResponseError, wazuh_runtime.NotConfigured) as exc:
            raise wazuh_runtime.api_error(exc) from exc
        ctx.audit("action_request.dry_run", f"action_request:{row.id}", {})
        scope = result["target_scope"]
        return ok(ctx, DryRunResult(expected_effect=result["expected_effect"], warnings=result["warnings"], target_scope=f"{scope['kind']}: {scope['target']} ({scope['count']} object)"))
    try:
        target = action_bridge.select_connector(ctx.db, ctx.tenant_id, row.action_type)
    except ApiError:
        target = None
    try:
        if target is not None and target.kind == "wazuh_response":
            result = wazuh_runtime.dry_run(ctx.db, target.row, row.action_type, row.target)
        else:
            result = _describe(row.action_type, validate_target(row.action_type, row.target), target.row if target is not None else None)
    except (TargetError, ResponseError, wazuh_runtime.NotConfigured) as exc:
        raise wazuh_runtime.api_error(exc) from exc
    ctx.audit("action_request.dry_run", f"action_request:{row.id}", {})
    scope = result["target_scope"]
    return ok(ctx, DryRunResult(expected_effect=result["expected_effect"], warnings=result["warnings"],
                                target_scope=f"{scope['kind']}: {scope['target']} ({scope['count']} object)"))


@router.post("/action-requests/{action_id}/execute", response_model=Envelope[ActionRequest])
def execute(action_id: str, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ACTIONS_EXECUTE, f"action_request:{action_id}")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash({"id": action_id})
    cached = idem_lookup(ctx, f"action.execute:{action_id}", key, h)
    if cached is not None:
        return cached
    row = get_or_404(ctx.db, ActionRequestRow, ctx, action_id, "action request", for_update=True)
    now = utcnow()
    if row.status == ActionStatus.EXECUTED.value:  # replay with a new key: report, never re-run
        return ok(ctx, action_out(row, ctx.db))
    try:
        check_executable(_state(row), now)  # re-verify approval, SoD, expiry, policy version from STORED state
    except PolicyViolation as exc:
        raise _violation(ctx, row.id, "action_request.execute", exc) from exc
    if row.action_type in AGENT_ACTIONS:  # the agent registry's own flag: no connector, executed in this transaction
        _execute_agent_action(ctx, row)
        out = action_out(row, ctx.db)
        idem_store(ctx, f"action.execute:{action_id}", key, h, 200, out.model_dump(mode="json"))
        return ok(ctx, out)
    if ticketing_runtime.handles_action(ctx.db, ctx.tenant_id, row.action_type):  # create_ticket -> Jira/ServiceNow (executing until the ticket exists)
        ticketing_runtime.execute_action(ctx, row)
        out = action_out(row, ctx.db)
        idem_store(ctx, f"action.execute:{action_id}", key, h, 200, out.model_dump(mode="json"))
        return ok(ctx, out)
    if row.action_type == ActionType.RELEASE_HOST.value:  # the reversal goes to the connector that isolated the host, through the same intent-before-send path
        try:
            parent, rel_conn = _release_context(ctx, row)
        except ApiError:
            ctx.deferred_audits.append(dict(action="action_request.execute", resource=f"action_request:{row.id}", result="failure", details={"reason": "connector_unavailable"}))
            raise
        if (parent.result or {}).get("released_by_action_id") not in (None, row.id):
            raise ApiError("CONFLICT", "this host has already been released")
        wazuh_runtime.execute_action(ctx, row, rel_conn, release_of=parent)
        out = action_out(row, ctx.db)
        idem_store(ctx, f"action.execute:{action_id}", key, h, 200, out.model_dump(mode="json"))
        return ok(ctx, out)
    try:
        target = action_bridge.select_connector(ctx.db, ctx.tenant_id, row.action_type)
    except ApiError:
        ctx.deferred_audits.append(dict(action="action_request.execute", resource=f"action_request:{row.id}",
                                        result="failure", details={"reason": "connector_unavailable"}))
        raise
    if target.kind == "webhook_action":
        return _dispatch_to_bridge(ctx, request, row, target.row, key, h)
    wazuh_runtime.execute_action(ctx, row, target.row)  # wazuh_response: executing until the manager confirms the agent ran it (never "executed" on send)
    out = action_out(row, ctx.db)
    idem_store(ctx, f"action.execute:{action_id}", key, h, 200, out.model_dump(mode="json"))
    return ok(ctx, out)


def _dispatch_to_bridge(ctx: RequestContext, request: Request, row: ActionRequestRow, connector: ConnectorRow, key: str, h: str) -> dict:
    """webhook_action: sign and send; the action becomes ``executing`` and is only ever ``executed`` by the bridge's signed callback."""
    try:
        res = action_bridge.dispatch(ctx.db, row, connector, case_id=row.case_id, public_base=str(request.base_url))
    except action_bridge.NotDelivered as exc:
        ctx.deferred_audits.append(dict(action="action_request.execute", resource=f"action_request:{row.id}", result="failure",
                                        details={"reason": "bridge_not_reached", "host": action_bridge.host_of((connector.config or {}).get("url"))}))
        raise ApiError("CONNECTOR_UNAVAILABLE", f"the response bridge did not accept the request ({exc}); the action remains approved") from exc
    row.status, row.dispatch, row.result = res["status"], res["dispatch"], res["result"]
    row.version += 1
    if row.status == ActionStatus.FAILED.value:
        add_case_event(ctx, row.case_id, "action_failed", before={"status": "approved"}, after={"status": "failed", "action_request_id": row.id, "error": "bridge_rejected"},
                       actor=ctx.user_id)
        ctx.audit("action_request.execute", f"action_request:{row.id}", {"action_type": row.action_type, "target": row.target, "outcome": "bridge_rejected"}, result="failure")
    else:
        add_case_event(ctx, row.case_id, "action_dispatched", before={"status": "approved"},
                       after={"status": "executing", "action_request_id": row.id, "connector": connector.id}, actor=ctx.user_id)
        ctx.audit("action_request.dispatch", f"action_request:{row.id}",
                  {"action_type": row.action_type, "target": row.target, "connector_id": connector.id, "attempts": row.dispatch["attempts"]})
    ctx.db.flush()
    out = action_out(row, ctx.db)
    idem_store(ctx, f"action.execute:{row.id}", key, h, 200, out.model_dump(mode="json"))
    return ok(ctx, out)
