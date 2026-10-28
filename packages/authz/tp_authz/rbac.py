"""Permission matrix. Deterministic code, never prompts (spec 2.3).

``actions:execute`` is held by roles that may *trigger* the execution worker; the server still
re-verifies approval, expiry, separation of duties and policy version before anything runs.
"""

from __future__ import annotations

from enum import StrEnum


class Permission(StrEnum):
    OVERVIEW_READ = "overview:read"
    SYSTEM_READ = "system:read"
    CONNECTORS_READ = "connectors:read"
    CONNECTORS_MANAGE = "connectors:manage"
    INGEST_WRITE = "ingest:write"
    ALERTS_READ = "alerts:read"
    ALERTS_UPDATE = "alerts:update"
    ALERTS_OVERRIDE_PRIORITY = "alerts:override_priority"
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_READ_RAW = "evidence:read_raw"
    INVESTIGATIONS_READ = "investigations:read"
    INVESTIGATIONS_START = "investigations:start"
    INVESTIGATIONS_CANCEL = "investigations:cancel"
    INVESTIGATIONS_FEEDBACK = "investigations:feedback"
    CASES_READ = "cases:read"
    CASES_CREATE = "cases:create"
    CASES_UPDATE = "cases:update"
    CASES_COMMENT = "cases:comment"
    CASES_EXPORT = "cases:export"
    ACTIONS_READ = "actions:read"
    ACTIONS_PROPOSE = "actions:propose"
    ACTIONS_DRY_RUN = "actions:dry_run"
    ACTIONS_APPROVE = "actions:approve"
    ACTIONS_EXECUTE = "actions:execute"
    AUDIT_READ = "audit:read"


P = Permission

_READ = {
    P.OVERVIEW_READ,
    P.SYSTEM_READ,
    P.CONNECTORS_READ,
    P.ALERTS_READ,
    P.EVIDENCE_READ,
    P.INVESTIGATIONS_READ,
    P.CASES_READ,
    P.ACTIONS_READ,
}
_L1 = _READ | {
    P.ALERTS_UPDATE,
    P.INVESTIGATIONS_START,
    P.INVESTIGATIONS_CANCEL,
    P.INVESTIGATIONS_FEEDBACK,
    P.CASES_CREATE,
    P.CASES_UPDATE,
    P.CASES_COMMENT,
}
_L2 = _L1 | {
    P.ALERTS_OVERRIDE_PRIORITY,
    P.EVIDENCE_READ_RAW,
    P.CASES_EXPORT,
    P.ACTIONS_PROPOSE,
    P.ACTIONS_DRY_RUN,
    P.ACTIONS_EXECUTE,
}
_MANAGER = _L2 | {P.ACTIONS_APPROVE, P.AUDIT_READ, P.INGEST_WRITE}
_ADMIN = _MANAGER | {P.CONNECTORS_MANAGE}
_AUDITOR = _READ | {P.AUDIT_READ, P.CASES_EXPORT, P.EVIDENCE_READ_RAW}

PERMISSIONS_BY_ROLE: dict[str, frozenset[Permission]] = {
    "analyst_l1": frozenset(_L1),
    "responder_l2": frozenset(_L2),
    "soc_manager": frozenset(_MANAGER),
    "admin": frozenset(_ADMIN),
    "auditor": frozenset(_AUDITOR),
}


def permissions_for(role: str) -> frozenset[Permission]:
    return PERMISSIONS_BY_ROLE.get(role, frozenset())


def has_permission(role: str, permission: Permission) -> bool:
    return permission in permissions_for(role)
