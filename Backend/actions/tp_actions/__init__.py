"""Action policy and the approval gate (FR-012). Deterministic code, never prompts."""

from .policy import (
    ACTION_POLICY_VERSION,
    DISRUPTIVE_ACTIONS,
    SYSTEM_PROPOSAL_APPROVALS,
    ActionState,
    PolicyViolation,
    check_approval,
    check_executable,
    check_proposal,
    check_system_proposal,
    expiry_for,
    required_approvals,
)

__all__ = [
    "ACTION_POLICY_VERSION",
    "DISRUPTIVE_ACTIONS",
    "ActionState",
    "SYSTEM_PROPOSAL_APPROVALS",
    "PolicyViolation",
    "check_approval",
    "check_executable",
    "check_proposal",
    "check_system_proposal",
    "expiry_for",
    "required_approvals",
]
