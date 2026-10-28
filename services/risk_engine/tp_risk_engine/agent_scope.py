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


@dataclass
class IdentityHit:
    """What one event means for one registered identity it is attributed to."""

    identity: AgentIdentity
    principal: str
    outcome: str  # "violation" | "needs_scoping" | "unevaluated" | "in_scope"
    violation: ScopeViolation | None = None
    family: str | None = None  # the action family (or "event"), for the needs-scoping summary


def _has_glob(pattern: str) -> bool:
    return any(c in pattern for c in "*?[")


class ScopeEvaluator:
    """Judge events against a fixed set of identities. Build it once (it precomputes per identity the lower-cased principal patterns, the normalised scopes and the
    judged families, and indexes the identities by tenant and by exact principal) and call `evaluate(ev)` per ingested event: the cost is O(principals in the event +
    glob patterns of its tenant + matching identities), independent of how many events were judged before and of how many identities exist.
    `detect_out_of_scope` is a loop over this class, so batch and per-event results are the same by construction."""

    def __init__(self, identities: list[AgentIdentity], *, policy: AgentScopePolicy = DEFAULT_AGENT_SCOPE_POLICY) -> None:
        self.policy = policy
        always = {x.lower() for x in policy.always_evaluate_families}
        self._info: list[dict[str, Any]] = []
        self._exact: dict[str, dict[str, list[int]]] = {}  # tenant -> lower-cased exact principal -> identity indexes (list order)
        self._globs: dict[str, list[tuple[str, int]]] = {}  # tenant -> (lower-cased pattern, identity index)
        for idx, ident in enumerate(identities):
            fams = _families(ident)
            info: dict[str, Any] = {
                "ident": ident, "scopes": [_norm(s) for s in ident.allowed_scopes], "scoped": bool(ident.allowed_scopes), "evaluated": fams | always, "expected": {},
            }
            for s in ident.allowed_scopes:
                info["expected"].setdefault(s.partition(":")[0].lower(), []).append(s)
            self._info.append(info)
            for pat in (p.lower() for p in ident.principals):
                if _has_glob(pat):
                    self._globs.setdefault(ident.tenant_id, []).append((pat, idx))
                else:
                    self._exact.setdefault(ident.tenant_id, {}).setdefault(pat, []).append(idx)

    def _attributed(self, ev: NormalizedEvent, candidates: list[str]) -> list[tuple[int, str]]:
        """(identity index, principal) in identity-list order; the principal is the FIRST candidate that matches any of the identity's patterns."""
        exact = self._exact.get(ev.tenant_id, {})
        globs = self._globs.get(ev.tenant_id, [])
        first: dict[int, str] = {}
        for cand in candidates:
            low = cand.lower()
            for idx in exact.get(low, ()):
                first.setdefault(idx, cand)
            for pat, idx in globs:
                if idx not in first and fnmatchcase(low, pat):
                    first[idx] = cand
        return [(idx, first[idx]) for idx in sorted(first)]

    def evaluate(self, ev: NormalizedEvent) -> list[IdentityHit]:
        candidates = event_principals(ev)
        if not candidates:
            return []
        hits_idx = self._attributed(ev, candidates)
        if not hits_idx:
            return []
        act = observed_action(ev)
        label = act.action if act else f"event:{ev.event_type}"
        norm_action = _norm(act.action) if act else ""
        out: list[IdentityHit] = []
        for idx, principal in hits_idx:
            info = self._info[idx]
            ident = info["ident"]
            if ident.status == "disabled":  # a disabled identity acting at all is out of scope by definition
                out.append(IdentityHit(ident, principal, "violation", _violation(ev, ident, principal, act, label, [], Priority.HIGH)))
                continue
            if ident.status == "unscoped" or not info["scoped"]:
                out.append(IdentityHit(ident, principal, "needs_scoping", None, act.family if act else "event"))
                continue
            if act is None or act.family not in info["evaluated"]:
                out.append(IdentityHit(ident, principal, "unevaluated"))
                continue
            if any(fnmatchcase(norm_action, sc) for sc in info["scopes"]):
                out.append(IdentityHit(ident, principal, "in_scope"))
                continue
            sev = Priority.CRITICAL if act.sensitive else Priority.HIGH
            out.append(IdentityHit(ident, principal, "violation", _violation(ev, ident, principal, act, label, info["expected"].get(act.family, []), sev)))
        return out

    def violations_for(self, ev: NormalizedEvent) -> list[ScopeViolation]:
        """Just the violations of ONE event (what `mark_out_of_scope` needs when the backend judges events as they arrive)."""
        return [h.violation for h in self.evaluate(ev) if h.violation is not None]


def detect_out_of_scope(
    identities: list[AgentIdentity],
    events: list[NormalizedEvent],
    *,
    policy: AgentScopePolicy = DEFAULT_AGENT_SCOPE_POLICY,
) -> ScopeReport:
    report = ScopeReport()
    scoping: dict[str, dict[str, Any]] = {}
    evaluator = ScopeEvaluator(identities, policy=policy)
    for ev in sorted(events, key=lambda e: (e.event_time, e.id)):
        for hit in evaluator.evaluate(ev):
            ident = hit.identity
            row = report.activity.setdefault(ident.id, {"events": 0, "last_seen": ev.event_time, "violations": 0})
            row["events"] += 1
            row["last_seen"] = max(row["last_seen"], ev.event_time)
            if hit.outcome == "violation":
                report.violations.append(hit.violation)  # type: ignore[arg-type]
                row["violations"] += 1
            elif hit.outcome == "needs_scoping":
                f = scoping.get(ident.id)
                if f is None:
                    f = scoping[ident.id] = {"principal": hit.principal, "first": ev.event_time, "last": ev.event_time, "count": 0, "families": {}, "samples": []}
                f["count"] += 1
                f["last"] = max(f["last"], ev.event_time)
                f["families"][hit.family] = None
                if len(f["samples"]) < 5:
                    f["samples"].append(ev.id)
            elif hit.outcome == "unevaluated":
                report.unevaluated += 1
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


_SEV_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def mark_out_of_scope(ev: NormalizedEvent, violations: list[ScopeViolation]) -> NormalizedEvent:
    """Copy of `ev` carrying the fields the score policy keys on (risk-policy-1.2: min High). Set by the backend from
    this module's output; never trusted from source-supplied content. Pass the violations of THIS event (`ScopeEvaluator.violations_for`) so the cost does not grow with the
    number of violations of other events; any extra violations in the list are ignored, as before."""
    mine = [v for v in violations if v.event_id == ev.id]
    if not mine:
        return ev
    worst = max(mine, key=lambda v: _SEV_RANK[v.severity.value])
    extra = {"agent_out_of_scope": True, "agent_id": worst.agent_id, "agent_scope_action": worst.action}
    return ev.model_copy(update={"fields": {**ev.fields, **extra}})
