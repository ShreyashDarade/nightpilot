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
    # Phase 1.5 (agentic threats)
    INCIDENTS_READ = "incidents:read"
    PAGES_ACK = "pages:ack"
    DECOYS_MANAGE = "decoys:manage"
    IDENTITIES_MANAGE = "agent_identities:manage"
    KILL_SWITCH_TENANT = "kill_switch:tenant"
    # Phase 2: hunting, intelligence, reports
    HUNTS_READ = "hunts:read"
    HUNTS_RUN = "hunts:run"
    HUNTS_WRITE = "hunts:write"
    INTEL_READ = "intel:read"
    REPORTS_READ = "reports:read"
    REPORTS_GENERATE = "reports:generate"
    REPORT_SCHEDULES_MANAGE = "report_schedules:manage"
    AI_READ = "ai:read"  # provider list, settings, usage (never key material)
    AI_TEST = "ai:test"  # one cheap authenticated call to a provider
    AI_MANAGE = "ai:manage"  # keys + settings (admin; key changes also need re-authentication)
    # Phase 4: administration
    NOTIFICATIONS_READ = "notifications:read"  # channels (never secrets) and the delivery log
    NOTIFICATIONS_MANAGE = "notifications:manage"  # create/change/delete channels, retry deliveries (admin; destination changes need re-authentication)
    SCANS_RUN = "scans:run"  # start a repository scan: a write that makes outbound fetches (analyst, L2, SOC manager, admin; never the read-only roles, the customer viewer or the service account)
    PROTECTION_READ = "protection:read"  # the threat-protection use cases (status, mapped rules, gaps) and the AI-agent-safety view: every staff role, not the customer viewer
    RULES_READ = "rules:read"  # detection rules (Sigma): list, view, export
    RULES_MANAGE = "rules:manage"  # import, test, request promotion (L2 and up)
    KNOWLEDGE_MANAGE = "knowledge:manage"  # runbooks / reference text the investigation search retrieves: add, list, read, delete (admin only)
    RULES_PROMOTE = "rules:promote"  # approve a promotion to production (SOC manager / admin; never the requester)
    ADMIN_SETTINGS_READ = "admin:settings:read"  # read-only view of the admin settings pages (audit sink, retention, portal, scoring, metering): admin and auditor
    ADMIN_SETTINGS = "admin:settings"  # audit sink, retention, exports (admin only; destination changes need re-authentication)
    USERS_MANAGE = "users:manage"  # users, roles, sessions, SCIM tokens (admin only; never granted by a group-less role)
    # not role-granted: held only by platform operators (a flag on the user, re-read from the DB each request)
    PLATFORM_OPERATE = "platform"


P = Permission

_READ = {
    P.RULES_READ,
    P.PROTECTION_READ,
    P.INCIDENTS_READ,
    P.HUNTS_READ,
    P.INTEL_READ,
    P.REPORTS_READ,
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
    P.PAGES_ACK,
    P.HUNTS_RUN,
    P.SCANS_RUN,
}
_L2 = _L1 | {
    P.ALERTS_OVERRIDE_PRIORITY,
    P.EVIDENCE_READ_RAW,
    P.CASES_EXPORT,
    P.ACTIONS_PROPOSE,
    P.ACTIONS_DRY_RUN,
    P.ACTIONS_EXECUTE,
    P.HUNTS_WRITE,
    P.REPORTS_GENERATE,
    P.RULES_MANAGE,
}
_MANAGER = _L2 | {P.RULES_PROMOTE, P.ACTIONS_APPROVE, P.AUDIT_READ, P.INGEST_WRITE, P.DECOYS_MANAGE, P.REPORT_SCHEDULES_MANAGE, P.AI_READ, P.AI_TEST, P.NOTIFICATIONS_READ}
_ADMIN = _MANAGER | {P.ADMIN_SETTINGS_READ, P.CONNECTORS_MANAGE, P.IDENTITIES_MANAGE, P.KILL_SWITCH_TENANT, P.AI_MANAGE, P.USERS_MANAGE, P.NOTIFICATIONS_MANAGE, P.ADMIN_SETTINGS, P.KNOWLEDGE_MANAGE}
_AUDITOR = _READ | {P.AUDIT_READ, P.CASES_EXPORT, P.NOTIFICATIONS_READ, P.ADMIN_SETTINGS_READ}  # (no raw evidence payloads: auditors read the audit trail and metadata)

# MSSP customer stakeholder (portal): read-only overview, incidents, cases and reports of ITS OWN tenant. No raw evidence, no alerts queue, no AI settings, no admin.
# Commenting on a case is NOT a role permission: it is allowed only when the tenant's admin turned portal comments on (see routes/cases.py).
_VIEWER = {P.OVERVIEW_READ, P.INCIDENTS_READ, P.CASES_READ, P.REPORTS_READ}

# Non-human service account (the agent-telemetry collector, any pushing integration): it may send events and nothing else. No reads, no UI, no other API; the collector's own status heartbeat is
# covered by the same permission. Never granted by an identity provider (SCIM / OIDC); an administrator creates it with a local password.
_INGEST_SERVICE = {P.INGEST_WRITE}
NON_HUMAN_ROLES = frozenset({"ingest_service"})

PERMISSIONS_BY_ROLE: dict[str, frozenset[Permission]] = {
    "analyst_l1": frozenset(_L1),
    "responder_l2": frozenset(_L2),
    "soc_manager": frozenset(_MANAGER),
    "admin": frozenset(_ADMIN),
    "auditor": frozenset(_AUDITOR),
    "customer_viewer": frozenset(_VIEWER),
    "ingest_service": frozenset(_INGEST_SERVICE),
}


def permissions_for(role: str) -> frozenset[Permission]:
    return PERMISSIONS_BY_ROLE.get(role, frozenset())


def has_permission(role: str, permission: Permission) -> bool:
    return permission in permissions_for(role)
