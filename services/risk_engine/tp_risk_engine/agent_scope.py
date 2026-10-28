"""Out-of-scope detection for registered non-human identities (docs/design/AGENTIC_THREATS.md, Phase 1.5 part 2).

An identity (CI token, service account, AI agent) declares what it may do as scope entries `<family>:<rest>`, e.g.
`egress:pkg-registry-cache.internal`, `k8s:get:pods`, `cloud:GetObject:s3://own-artifacts/*`. Each normalized event is
mapped to one concrete action string in the same shape (`k8s:create:clusterrolebindings`, `egress:evil.example`,
`cloud:GetObject:s3://partner/...`) and matched against the identity's scopes with glob patterns.

This is deliberately NOT a speed or volume heuristic (those drown in legitimate automation). It is a deterministic
comparison of what an identity did against what it declared. Semantics:

* Default-deny WITHIN the families an identity has scopes for: if an identity lists any `egress:*` scope, every other
  egress action it performs is a violation.
* High-risk families (k8s, cloud, audit, runtime) are ALWAYS judged (agent-scope-1.1), whether or not the identity
  declared scopes in them: an identity that only declared egress has, by its own declaration, no business changing
  cluster roles or reading cloud storage, so "did not declare the family" must not mean "never judged" (the same
  principle as "missing is not zero"). agent-scope-1.0, the earlier default, judged only declared families and stays
  frozen for reproducibility.
* An identity with no scopes (status "unscoped") yields a single "needs scoping" finding, not a violation per event,
  so one unregistered CI token cannot flood the queue.
* A disabled identity that acts at all is a violation (nothing it does is in scope).
* Events attach to an identity only through `principals` (SA subject, role ARN, token id; glob allowed) and only
  within the identity's own tenant.

A violation is a min-High signal through the score policy (`agent_out_of_scope` field, risk-policy-1.2); privilege
changes, audit tampering and cross-org access are rated Critical (and the forced-Critical rules still apply).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from triagepilot_schemas import AgentIdentity, NormalizedEvent, Priority, ScopeViolation, ScopingFinding

from .components import _lookup

AGENT_SCOPE_POLICY_VERSION = "agent-scope-1.1"
AGENT_SCOPE_POLICY_V1_0_VERSION = "agent-scope-1.0"
HIGH_RISK_FAMILIES = ("k8s", "cloud", "audit", "runtime")
_CASE_INSENSITIVE_FAMILIES = {"egress", "k8s", "runtime", "audit", "decoy", "event"}
_SENSITIVE_K8S_RESOURCES = {"clusterrolebindings", "rolebindings", "clusterroles", "roles"}
_SENSITIVE_CLOUD_EVENTS = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteLogGroup", "DeleteFlowLogs"}


@dataclass(frozen=True)
class AgentScopePolicy:
    version: str = AGENT_SCOPE_POLICY_VERSION
    # Families judged even when an identity declares no scope in them.
    always_evaluate_families: tuple[str, ...] = HIGH_RISK_FAMILIES


# 1.0 is frozen: it judged only the families an identity had declared scopes for.
AGENT_SCOPE_POLICY_V1_0 = AgentScopePolicy(version=AGENT_SCOPE_POLICY_V1_0_VERSION, always_evaluate_families=())
DEFAULT_AGENT_SCOPE_POLICY = AgentScopePolicy()
AGENT_SCOPE_POLICIES: dict[str, AgentScopePolicy] = {
    AGENT_SCOPE_POLICY_V1_0_VERSION: AGENT_SCOPE_POLICY_V1_0,
    AGENT_SCOPE_POLICY_VERSION: DEFAULT_AGENT_SCOPE_POLICY,
}


def get_agent_scope_policy(version: str) -> AgentScopePolicy:
    """The exact policy a recorded violation set was computed with."""
    return AGENT_SCOPE_POLICIES[version]


@dataclass(frozen=True)
class ObservedAction:
    family: str
    action: str  # canonical "<family>:<rest>"
    resource: str
    sensitive: bool = False


@dataclass
class ScopeReport:
    violations: list[ScopeViolation] = field(default_factory=list)
    needs_scoping: list[ScopingFinding] = field(default_factory=list)
    # per identity: events attributed to it (for last_seen / activity counters; includes in-scope events)
    activity: dict[str, dict[str, Any]] = field(default_factory=dict)
    unevaluated: int = 0  # attributed events whose action family the identity has no scope for (not judged)


# ------------------------------------------------------------------ event -> action


def observed_action(ev: NormalizedEvent) -> ObservedAction | None:
    """The one concrete action an event represents, or None if it is not an action we can judge."""
    f = ev.fields
    t = ev.event_type
    if t == "k8s_audit":
        k8s = _lookup(ev, "k8s") or {}
        verb, res = str(k8s.get("verb") or ""), str(k8s.get("resource") or "")
        if verb and res:
            sens = res in _SENSITIVE_K8S_RESOURCES and verb in {"create", "update", "patch", "delete"}
            return ObservedAction("k8s", f"k8s:{verb}:{res}".lower(), res, sens)
    if t in {"proxy_request", "network_conn", "dns_query"}:
        host = f.get("dest_host") or next((e.value for e in ev.entities if e.kind == "domain"), None)
        if host:
            return ObservedAction("egress", f"egress:{str(host).lower()}", str(host).lower())
    if f.get("event_name") and t not in {"audit_log_gap"}:  # CloudTrail-shaped
        name, res = str(f["event_name"]), str(f.get("resource") or "")
        sens = t == "cross_org_data_access" or name in _SENSITIVE_CLOUD_EVENTS or bool(f.get("audit_log_tampered"))
        return ObservedAction("cloud", f"cloud:{name}:{res}", res, sens)
    if t in {"audit_log_deleted", "audit_log_gap"}:
        kind = t.removeprefix("audit_log_")
        return ObservedAction("audit", f"audit:log_{kind}", str(f.get("log_source") or ""), True)
    if t in {"container_escape", "runtime_alert"}:
        return ObservedAction("runtime", f"runtime:{t}", str(f.get("rule") or t), t == "container_escape")
    if t == "decoy_tripped":
        return ObservedAction("decoy", "decoy:tripped", ev.title, True)
    return None


def event_principals(ev: NormalizedEvent) -> list[str]:
    """Identifiers in the event that could name the acting identity (structured data only, never free text)."""
    out: list[str] = []
    for e in ev.entities:
        if e.kind == "user":
            out.append(e.value)
    k8s = _lookup(ev, "k8s")
    if isinstance(k8s, dict) and k8s.get("subject"):
        out.append(str(k8s["subject"]))
    for key in ("principal", "actor"):
        v = ev.fields.get(key)
        if isinstance(v, str) and v:
            out.append(v)
    seen: dict[str, None] = {}
    for p in out:
        seen.setdefault(p, None)
    return list(seen)


def _norm(action: str) -> str:
    family, _, rest = action.partition(":")
    family = family.lower()
    return f"{family}:{rest.lower() if family in _CASE_INSENSITIVE_FAMILIES else rest}"


def _scope_matches(scope: str, action: str) -> bool:
    return fnmatchcase(_norm(action), _norm(scope))


def _principal_match(identity: AgentIdentity, candidates: list[str]) -> str | None:
    for cand in candidates:
        for pat in identity.principals:
            if fnmatchcase(cand.lower(), pat.lower()):
                return cand
    return None


def _families(identity: AgentIdentity) -> set[str]:
    return {s.partition(":")[0].lower() for s in identity.allowed_scopes if s}


# ------------------------------------------------------------------ detection


def detect_out_of_scope(
    identities: list[AgentIdentity],
    events: list[NormalizedEvent],
    *,
    policy: AgentScopePolicy = DEFAULT_AGENT_SCOPE_POLICY,
) -> ScopeReport:
    report = ScopeReport()
    scoping: dict[str, dict[str, Any]] = {}
    for ev in sorted(events, key=lambda e: (e.event_time, e.id)):
        candidates = event_principals(ev)
        if not candidates:
            continue
        act = observed_action(ev)
        for ident in identities:
            if ident.tenant_id != ev.tenant_id:  # never attribute across tenants
                continue
            principal = _principal_match(ident, candidates)
            if principal is None:
                continue
            row = report.activity.setdefault(ident.id, {"events": 0, "last_seen": ev.event_time, "violations": 0})
            row["events"] += 1
            row["last_seen"] = max(row["last_seen"], ev.event_time)
            label = act.action if act else f"event:{ev.event_type}"

            if ident.status == "disabled":  # a disabled identity acting at all is out of scope by definition
                report.violations.append(_violation(ev, ident, principal, act, label, [], Priority.HIGH))
                row["violations"] += 1
                continue
            if ident.status == "unscoped" or not ident.allowed_scopes:
                f = scoping.get(ident.id)
                if f is None:
                    f = scoping[ident.id] = {"principal": principal, "first": ev.event_time, "last": ev.event_time, "count": 0, "families": {}, "samples": []}
                f["count"] += 1
                f["last"] = max(f["last"], ev.event_time)
                f["families"][act.family if act else "event"] = None
                if len(f["samples"]) < 5:
                    f["samples"].append(ev.id)
                continue
            if act is None:
                report.unevaluated += 1
                continue
            evaluated = _families(ident) | {x.lower() for x in policy.always_evaluate_families}
            if act.family not in evaluated:
                report.unevaluated += 1
                continue
            if any(_scope_matches(s, act.action) for s in ident.allowed_scopes):
                continue
            expected = [s for s in ident.allowed_scopes if s.partition(":")[0].lower() == act.family]
            sev = Priority.CRITICAL if act.sensitive else Priority.HIGH
            report.violations.append(_violation(ev, ident, principal, act, label, expected, sev))
            row["violations"] += 1
    report.needs_scoping = [
        ScopingFinding(
            agent_id=aid, principal=f["principal"], first_seen=f["first"], last_seen=f["last"], event_count=f["count"],
            families_seen=list(f["families"]), sample_event_ids=f["samples"],
            message=f"Registered identity {aid} acted {f['count']} time(s) in {', '.join(f['families'])} with no declared scopes; "
                    "declare allowed_scopes so its activity can be checked.",
        )
        for aid, f in scoping.items()
    ]
    return report


def _violation(ev: NormalizedEvent, ident: AgentIdentity, principal: str, act: ObservedAction | None, label: str,
               expected: list[str], severity: Priority) -> ScopeViolation:
    return ScopeViolation(
        at=ev.event_time, agent_id=ident.id, principal=principal, action=label,
        resource=act.resource if act else ev.title, expected_scope=expected, event_id=ev.id, severity=severity,
    )


def mark_out_of_scope(ev: NormalizedEvent, violations: list[ScopeViolation]) -> NormalizedEvent:
    """Copy of `ev` carrying the fields the score policy keys on (risk-policy-1.2: min High). Set by the backend from
    this module's output; never trusted from source-supplied content."""
    mine = [v for v in violations if v.event_id == ev.id]
    if not mine:
        return ev
    worst = max(mine, key=lambda v: ["informational", "low", "medium", "high", "critical"].index(v.severity.value))
    extra = {"agent_out_of_scope": True, "agent_id": worst.agent_id, "agent_scope_action": worst.action}
    return ev.model_copy(update={"fields": {**ev.fields, **extra}})
