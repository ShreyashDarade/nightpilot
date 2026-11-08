"""Response playbook for threat-detector findings: a CRITICAL finding PROPOSES a response action. Nothing here ever executes anything.

* ``implant`` finding on a host      -> ``isolate_host`` for that host (needs a response connector in the tenant: otherwise nothing is proposed and the reason is recorded)
* ``ai_agent`` finding on an agent   -> ``disable_agent`` for that registered agent (its executor flips ``AgentRow.disabled`` and does nothing else)

The proposal is an ordinary action request, created exactly as ``POST /v1/cases/{id}/action-requests`` creates one (case event, audit event, ``action.pending_approval`` notification), with
status ``pending_approval``. The proposer is the system actor ``system:detector``, which can propose and nothing else: it holds no role, so it can neither approve nor execute. Because no human
proposed it, it needs TWO distinct human approvals (``required_approvals = 2``), so a person-to-person check stays in place; approval, expiry, policy version and execution are the same
gate (``triagepilot.actions``) as for any action. An action request belongs to a case: the finding's alert's case when it has one, else a case opened for the finding.

While a proposal for the same host/agent is open (pending approval, approved, executing) a repeated finding creates no second one: the open proposal's id is returned.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.actions import (
    ACTION_POLICY_VERSION,
    SYSTEM_PROPOSAL_APPROVALS,
    PolicyViolation,
    check_system_proposal,
    expiry_for,
)
from triagepilot.cases import sla_due
from triagepilot.connectors import TargetError, validate_target
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.detector_models import AgentRow, FindingRow
from triagepilot_api.db.models import ActionRequestRow, AlertRow, CaseAlertRow, CaseEventRow, CaseRow
from triagepilot_api.response import action_bridge
from triagepilot_api.trust import audit
from triagepilot_api.work import notifications
from triagepilot_api.work import ticketing as ticketing_runtime

log = logging.getLogger("triagepilot.finding_response")

ACTOR = "system:detector"
OPEN_STATUSES = ("pending_approval", "approved", "executing")
EFFECTS = {
    "isolate_host": "Host {t} would be cut off from the network except the management channel.",
    "disable_agent": "Agent {t} would be marked disabled in the agent registry, and nothing else would change.",
}
ROLLBACKS = {"isolate_host": "release_host (its own approved action)", "disable_agent": "enable_agent (its own approved action)"}


def _note(db: Session, finding: FindingRow, state: str, reason: str) -> None:
    """Record why nothing was proposed, on the finding (``threshold.response_playbook``) and in the audit trail."""
    finding.threshold = {**(finding.threshold or {}), "response_playbook": {"proposed": False, "state": state, "reason": reason}}
    audit.record(db, tenant_id=finding.tenant_id, actor=ACTOR, action="finding.response_not_proposed", resource=f"finding:{finding.id}", correlation_id=new_id("req"),
                 result="success", details={"proposed": False, "state": state, "reason": reason, "category": finding.category, "entity_kind": (finding.entity or {}).get("kind")})


def _open_proposal(db: Session, tenant_id: str, action_type: str, target: str, now: datetime) -> ActionRequestRow | None:
    rows = db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == tenant_id, ActionRequestRow.action_type == action_type, ActionRequestRow.target == target,
                                                     ActionRequestRow.status.in_(OPEN_STATUSES)).order_by(ActionRequestRow.created_at.desc())).scalars().all()
    for r in rows:
        if r.status in ("pending_approval", "approved") and r.expires_at <= now:
            continue  # expired: the gate refuses it, so it does not count as open
        return r
    return None


def _case_for(db: Session, finding: FindingRow, now: datetime) -> CaseRow:
    if finding.alert_id:
        alert = db.execute(select(AlertRow).where(AlertRow.tenant_id == finding.tenant_id, AlertRow.id == finding.alert_id)).scalar_one_or_none()
        if alert is not None and alert.case_id:
            case = db.execute(select(CaseRow).where(CaseRow.tenant_id == finding.tenant_id, CaseRow.id == alert.case_id)).scalar_one_or_none()
            if case is not None and case.status != "closed":
                return case
    else:
        alert = None
    severity = finding.severity if finding.severity in ("critical", "high", "medium", "low", "informational") else "high"
    case = CaseRow(id=new_id("case"), tenant_id=finding.tenant_id, title=f"Detector finding: {finding.title}"[:400], severity=severity, status="open", owner_id=None,
                   sla_due_at=sla_due(severity, now), tags=["detector", finding.category][:20], version=1, created_at=now, updated_at=now)
    db.add(case)
    db.flush()
    db.add(CaseEventRow(id=new_id("cev"), tenant_id=case.tenant_id, case_id=case.id, event_type="created", actor=ACTOR, timestamp=now, before=None,
                        after={"title": case.title, "severity": case.severity, "status": "open", "owner_id": None, "finding_id": finding.id}, body=None, reason=None))
    if alert is not None:
        db.add(CaseAlertRow(tenant_id=case.tenant_id, case_id=case.id, alert_id=alert.id))
        db.add(CaseEventRow(id=new_id("cev"), tenant_id=case.tenant_id, case_id=case.id, event_type="alert_linked", actor=ACTOR, timestamp=now,
                            before={"alert_status": alert.status}, after={"alert_id": alert.id, "alert_status": "escalated"}, body=None, reason=None))
        alert.case_id, alert.status, alert.updated_at = case.id, "escalated", now
    audit.record(db, tenant_id=case.tenant_id, actor=ACTOR, action="case.create", resource=f"case:{case.id}", correlation_id=new_id("req"),
                 details={"alert_ids": [alert.id] if alert else [], "severity": case.severity, "finding_id": finding.id})
    ticketing_runtime.on_case_created(db, case.tenant_id, case)
    db.flush()
    return case


def resolve_agent(db: Session, tenant_id: str, ref: str) -> AgentRow | None:
    """A registered agent by id, else by name (detectors see agents by the name that appears in events)."""
    ref = ref.strip()
    by_id = db.execute(select(AgentRow).where(AgentRow.tenant_id == tenant_id, AgentRow.id == ref)).scalar_one_or_none()
    return by_id or db.execute(select(AgentRow).where(AgentRow.tenant_id == tenant_id, AgentRow.name == ref)).scalar_one_or_none()


def propose_response(db: Session, tenant_id: str, finding: FindingRow, now: datetime | None = None) -> str | None:
    """The id of the action request this finding proposes (or the open one it duplicates), None when it proposes nothing. Never executes. The caller stores the id as ``proposed_action_id``."""
    now = now or utcnow()
    if finding.severity != "critical":
        return None
    kind, value = str((finding.entity or {}).get("kind") or ""), str((finding.entity or {}).get("value") or "").strip()
    if finding.category == "implant" and kind == "host":
        action_type = "isolate_host"
    elif finding.category == "ai_agent" and kind == "agent":
        action_type = "disable_agent"
    else:
        return None
    if not value:
        return None
    if action_type == "isolate_host":
        try:
            target = validate_target(action_type, value)
        except TargetError:
            _note(db, finding, "invalid_target", "the finding's host is not a single valid host name")
            return None
        try:
            action_bridge.select_connector(db, tenant_id, action_type)
        except ApiError:
            _note(db, finding, "no_response_connector", "no active response connector is configured for isolate_host, so nothing was proposed")
            return None
    else:
        agent = resolve_agent(db, tenant_id, value)
        if agent is None:
            _note(db, finding, "agent_not_registered", "the agent is not in the agent registry, so there is nothing to disable")
            return None
        if agent.disabled:
            _note(db, finding, "already_disabled", "the agent is already disabled")
            return None
        target = agent.id
    existing = _open_proposal(db, tenant_id, action_type, target, now)
    if existing is not None:
        return existing.id  # a repeated finding while a proposal is open: no second request
    if action_type == "isolate_host":
        for r in db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == tenant_id, ActionRequestRow.action_type == "isolate_host", ActionRequestRow.target == target,
                                                           ActionRequestRow.status == "executed")).scalars():
            if not (r.result or {}).get("released_by_action_id"):
                _note(db, finding, "already_isolated", f"the host is already isolated by action {r.id} (not released)")
                return None
    try:
        check_system_proposal(ACTOR, action_type, finding.id)
    except PolicyViolation as exc:  # cannot happen for the fixed actor above; kept so a policy change fails loudly instead of proposing around it
        _note(db, finding, "policy_refused", exc.message)
        return None
    case = _case_for(db, finding, now)
    ent = f"{kind} {target}"
    row = ActionRequestRow(
        id=new_id("act"), tenant_id=tenant_id, case_id=case.id, action_type=action_type, target=target,
        rationale=(f"Proposed automatically by the response playbook: critical {finding.category} finding {finding.id} ({finding.detector_id} {finding.detector_version}) on {ent}. "
                   f"{finding.title}. {finding.explanation}")[:2000],
        evidence_ids=[], risk_level="high", expected_effect=EFFECTS[action_type].format(t=target), rollback=ROLLBACKS[action_type], proposed_by=ACTOR, from_run_id=None,
        status="pending_approval", policy_version=ACTION_POLICY_VERSION, required_approvals=SYSTEM_PROPOSAL_APPROVALS, approvals=[], expires_at=expiry_for(now),
        execution_key=new_id("exk"), version=1, created_at=now, parent_action_id=None)
    db.add(row)
    db.flush()
    db.add(CaseEventRow(id=new_id("cev"), tenant_id=tenant_id, case_id=case.id, event_type="action_requested", actor=ACTOR, timestamp=now, before=None,
                        after={"action_request_id": row.id, "action_type": row.action_type, "target": row.target, "status": row.status, "finding_id": finding.id}, body=None, reason=None))
    audit.record(db, tenant_id=tenant_id, actor=ACTOR, action="action_request.create", resource=f"action_request:{row.id}", correlation_id=new_id("req"),
                 details={"action_type": row.action_type, "target": row.target, "case_id": case.id, "policy_version": row.policy_version, "finding_id": finding.id,
                          "required_approvals": row.required_approvals})
    notifications.emit(db, tenant_id, "action.pending_approval", {
        "action_request_id": row.id, "case_id": case.id, "action_type": row.action_type, "target": row.target, "risk_level": row.risk_level, "proposed_by": row.proposed_by,
        "expires_at": row.expires_at.isoformat().replace("+00:00", "Z"), "path": f"/v1/cases/{case.id}"}, dedup_key=f"action.pending_approval:{row.id}")
    finding.threshold = {**(finding.threshold or {}), "response_playbook": {"proposed": True, "action_id": row.id, "action_type": action_type}}
    db.flush()
    return row.id


_: Any = None
