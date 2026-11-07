"""Versioned customer action policy + approval verification.

The same checks run at approval time and again at execution time, against *stored* state, so a
direct API call, a forged approval record or a replayed request cannot reach a connector.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

ACTION_POLICY_VERSION = "action-policy-1.0.0"

DISRUPTIVE_ACTIONS = {"isolate_host", "disable_account", "block_ip", "reset_credentials", "disable_agent"}
PROPOSER_ROLES = {"responder_l2", "soc_manager", "admin"}
APPROVER_ROLES = {"soc_manager", "admin"}
EXPIRY_HOURS = 24
SYSTEM_PROPOSER_PREFIX = "system:"  # a response playbook (detector finding) proposes as "system:<name>"; it can propose, never approve or execute
SYSTEM_PROPOSAL_APPROVALS = 2  # nobody on the human side proposed it, so TWO distinct people must approve it (a user proposal has one proposer and one approver: also two people)


class PolicyViolation(Exception):
    """``code`` is an API error code (see docs/contracts/api.md); ``message`` is safe to return."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ActionState:
    """Stored state of an action request (never client supplied)."""

    id: str
    tenant_id: str
    action_type: str
    proposed_by: str
    status: str
    policy_version: str
    required_approvals: int
    expires_at: datetime
    approvals: list[dict[str, Any]] = field(default_factory=list)


def required_approvals(action_type: str) -> int:
    return 1  # raise per action type / tenant policy later without touching callers


def expiry_for(now: datetime) -> datetime:
    return now + timedelta(hours=EXPIRY_HOURS)


def check_proposal(role: str, action_type: str, evidence_ids: list[str]) -> None:
    if role not in PROPOSER_ROLES:
        raise PolicyViolation("PERMISSION_DENIED", "your role cannot propose response actions")
    if action_type in DISRUPTIVE_ACTIONS and not evidence_ids:
        raise PolicyViolation("VALIDATION_ERROR", "disruptive actions must cite supporting evidence")


def check_system_proposal(proposer: str, action_type: str, basis: str) -> None:
    """The playbook's counterpart of ``check_proposal``: a system actor (not a role) proposes a disruptive action, and instead of evidence ids it must name the finding that justifies it."""
    if not proposer.startswith(SYSTEM_PROPOSER_PREFIX) or len(proposer) <= len(SYSTEM_PROPOSER_PREFIX):
        raise PolicyViolation("PERMISSION_DENIED", "only a system actor can propose through a response playbook")
    if action_type in DISRUPTIVE_ACTIONS and not basis.strip():
        raise PolicyViolation("VALIDATION_ERROR", "disruptive actions must cite what justifies them (the finding id)")


def check_approval(state: ActionState, approver_id: str, approver_role: str, decision: str, now: datetime) -> None:
    if approver_role not in APPROVER_ROLES:
        raise PolicyViolation("PERMISSION_DENIED", "your role cannot approve response actions")
    if approver_id == state.proposed_by:
        raise PolicyViolation("PERMISSION_DENIED", "separation of duties: you cannot decide your own proposal")
    if state.policy_version != ACTION_POLICY_VERSION:
        raise PolicyViolation("CONFLICT", "action was proposed under a different policy version; re-propose it")
    if now >= state.expires_at:
        raise PolicyViolation("RESOURCE_EXPIRED", "action request has expired")
    if state.status != "pending_approval":
        raise PolicyViolation("CONFLICT", f"action request is '{state.status}', not pending approval")
    if any(a.get("approver") == approver_id for a in state.approvals):
        raise PolicyViolation("CONFLICT", "you have already decided this action request")
    if decision not in {"approve", "reject"}:
        raise PolicyViolation("VALIDATION_ERROR", "decision must be 'approve' or 'reject'")


def check_executable(state: ActionState, now: datetime) -> None:
    """Re-verify everything server-side immediately before touching a connector."""
    if state.status == "executed":
        return  # caller treats as idempotent replay
    if state.status in {"rejected", "failed", "rolled_back", "executing"}:
        raise PolicyViolation("CONFLICT", f"action request is '{state.status}' and cannot be executed")
    if state.status != "approved":
        raise PolicyViolation("ACTION_APPROVAL_REQUIRED", "action has not been approved")
    if now >= state.expires_at:
        raise PolicyViolation("RESOURCE_EXPIRED", "approval has expired")
    if state.policy_version != ACTION_POLICY_VERSION:
        raise PolicyViolation("ACTION_APPROVAL_REQUIRED", "approval was granted under a superseded policy version")
    valid = [
        a
        for a in state.approvals
        if a.get("decision") == "approve"
        and a.get("approver")
        and a.get("approver") != state.proposed_by  # separation of duties, re-checked from stored data
        and a.get("approver_role") in APPROVER_ROLES
    ]
    distinct = {a["approver"] for a in valid}
    if len(distinct) < state.required_approvals:
        raise PolicyViolation("ACTION_APPROVAL_REQUIRED", "required approvals are missing or invalid")
    if any(a.get("decision") == "reject" for a in state.approvals):
        raise PolicyViolation("CONFLICT", "action request was rejected")
