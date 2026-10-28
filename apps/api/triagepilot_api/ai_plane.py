"""Adapter to the AI plane (owned by proj-hit-b3) with guarded imports and local fallbacks.

Real modules (when present): ``tp_risk_engine.score``, ``tp_investigations.run_investigation_full``,
``tp_enrichment.OfflineIntelProvider``. Until they are installed the stubs below keep the API fully
functional: a valid ScoreResult, a deterministic investigation, and a tiny built-in IOC list.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from triagepilot_schemas import (
    ActionProposal,
    Claim,
    Entity,
    Evidence,
    IntelObservation,
    InvestigationResult,
    ModelUsage,
    Priority,
    RunContext,
    RunStatus,
    RunStep,
    ScoreComponent,
    ScoreInputs,
    ScorePolicy,
    ScoreResult,
)
from triagepilot_schemas.protocols import EvidenceTools

log = logging.getLogger("triagepilot.ai_plane")

# ----------------------------------------------------------------------------- risk scoring

STUB_POLICY = ScorePolicy(
    version="stub-0.1",
    weights={
        "source_severity": 22, "asset_criticality": 18, "exploitability": 16, "threat_intel_confidence": 14,
        "behavioral_anomaly": 12, "exposure_scope": 10, "identity_risk": 8,
    },
    thresholds={Priority.CRITICAL: 85, Priority.HIGH: 65, Priority.MEDIUM: 40, Priority.LOW: 20, Priority.INFO: 0},
    min_priority_rules=[{"technique": "T1486", "min": "critical"}],
)
_SEV = {"critical": 95, "high": 80, "medium": 55, "low": 30, "informational": 10, "info": 10}
_ORDER = [Priority.INFO, Priority.LOW, Priority.MEDIUM, Priority.HIGH, Priority.CRITICAL]


def stub_score(inputs: ScoreInputs, policy: ScorePolicy | None = None) -> ScoreResult:
    policy = policy or STUB_POLICY
    ev = inputs.events
    sev_vals = [_SEV[e.severity_native.lower()] for e in ev if e.severity_native and e.severity_native.lower() in _SEV]
    src = max(sev_vals) if sev_vals else None
    crit = [c.criticality for c in inputs.asset_context if c.criticality is not None]
    intel = max((i.confidence * 100 for i in inputs.intel_matches), default=None)
    techs = {t for e in ev for t in e.attack_techniques}
    hosts = {x.value for e in ev for x in e.entities if x.kind == "host"}
    users = {x.value for e in ev for x in e.entities if x.kind == "user"}
    values: dict[str, float | None] = {
        "source_severity": src,
        "asset_criticality": float(max(crit)) if crit else None,
        "exploitability": None,
        "threat_intel_confidence": intel,
        "behavioral_anomaly": min(100.0, 30.0 * len(techs)) if techs else None,
        "exposure_scope": min(100.0, 25.0 * len(hosts)) if hosts else None,
        "identity_risk": min(100.0, 35.0 * len(users)) if users else None,
    }
    total_w = sum(policy.weights.values()) or 1.0
    obs_w = sum(w for k, w in policy.weights.items() if values.get(k) is not None)
    score = sum(policy.weights[k] * v for k, v in values.items() if v is not None) / obs_w if obs_w else 0.0
    priority = Priority.INFO
    for p in _ORDER:
        if score >= policy.thresholds.get(p, 0):
            priority = p
    reasons = [f"stub:{k}" for k, v in values.items() if v is not None]
    for rule in policy.min_priority_rules:
        if rule.get("technique") in techs and _ORDER.index(Priority(rule["min"])) > _ORDER.index(priority):
            priority = Priority(rule["min"])
            reasons.append(f"min_priority:{rule['technique']}")
    return ScoreResult(
        score=round(score, 1),
        priority=priority,
        completeness=round(obs_w / total_w, 3),
        components=[
            ScoreComponent(name=k, weight=policy.weights[k] / total_w, value=v, reason_codes=[f"stub:{k}"] if v is not None else [])  # type: ignore[arg-type]
            for k, v in values.items()
        ],
        missing_inputs=[k for k, v in values.items() if v is None],
        reason_codes=reasons,
        policy_version=policy.version,
        computed_at=datetime.now(UTC),
    )


def get_scorer() -> tuple[Callable[[ScoreInputs, ScorePolicy], ScoreResult], ScorePolicy, str]:
    """Returns (score_fn, policy, provider_name)."""
    try:
        import tp_risk_engine  # type: ignore[import-not-found]

        policy = getattr(tp_risk_engine, "DEFAULT_POLICY", None)
        if policy is not None:
            return tp_risk_engine.score, policy, "tp_risk_engine"
    except ImportError:
        pass
    return stub_score, STUB_POLICY, "stub"


# ----------------------------------------------------------------------------- enrichment (intel)

_SAMPLE_IOCS: dict[str, IntelObservation] = {
    "198.51.100.23": IntelObservation(
        indicator="198.51.100.23", type="ip", source="sample-feed", confidence=0.92,
        summary="Known phishing-kit C2 (sample data)", license_ref="CC0-sample"),
    "203.0.113.77": IntelObservation(
        indicator="203.0.113.77", type="ip", source="sample-feed", confidence=0.85,
        summary="Credential-stuffing source (sample data)", license_ref="CC0-sample"),
    "login-acme-secure.example": IntelObservation(
        indicator="login-acme-secure.example", type="domain", source="sample-feed", confidence=0.9,
        summary="Phishing domain impersonating a login portal (sample data)", license_ref="CC0-sample"),
}


class FallbackIntel:
    def lookup(self, indicator: str) -> list[IntelObservation]:
        hit = _SAMPLE_IOCS.get(indicator.lower())
        return [hit] if hit else []


def get_intel_provider() -> Any:
    try:
        from tp_enrichment import OfflineIntelProvider  # type: ignore[import-not-found]

        return _Chain(OfflineIntelProvider(), FallbackIntel())
    except ImportError:
        return FallbackIntel()


class _Chain:
    def __init__(self, *providers: Any):
        self.providers = providers

    def lookup(self, indicator: str) -> list[IntelObservation]:
        out: list[IntelObservation] = []
        seen: set[tuple[str, str]] = set()
        for p in self.providers:
            for o in p.lookup(indicator):
                key = (o.indicator, o.source)
                if key not in seen:
                    seen.add(key)
                    out.append(o)
        return out


# ----------------------------------------------------------------------------- investigations


@dataclass
class Outcome:
    result: InvestigationResult | None
    status: RunStatus
    steps: list[RunStep] = field(default_factory=list)
    usage: list[ModelUsage] = field(default_factory=list)
    prompt_version: str = "stub-1"
    retrieval_version: str = "stub-1"
    error: str | None = None
    security_events: list[dict[str, Any]] = field(default_factory=list)  # persisted as audit events (FR-013)


Investigator = Callable[..., Outcome]


def stub_investigation(
    ctx: RunContext, tools: EvidenceTools, *, on_step: Callable[[RunStep], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> Outcome:
    """Deterministic fallback: exercises every tool, cites only evidence the tools returned."""
    steps: list[RunStep] = []

    def step(index: int, node: str, tool: str | None, ev: list[Evidence], note: str) -> None:
        now = datetime.now(UTC)
        s = RunStep(index=index, node=node, status="ok", started_at=now, finished_at=now, tool=tool,
                    evidence_ids=[e.id for e in ev], note=note)
        steps.append(s)
        if on_step:
            on_step(s)

    def cancelled() -> bool:
        return bool(is_cancelled and is_cancelled())

    events = tools.get_alert_events(ctx.alert_id)
    step(0, "execute_tools", "get_alert_events", events, f"{len(events)} events")
    intel: list[Evidence] = []
    hosts: list[str] = []
    for e in events:
        for ent in e.fields.get("entities", []):
            if ent.get("kind") == "ip" and not cancelled():
                intel += tools.lookup_intel(ent["value"])
            if ent.get("kind") == "host" and ent["value"] not in hosts:
                hosts.append(ent["value"])
    step(1, "execute_tools", "lookup_intel", intel, f"{len(intel)} intel matches")
    assets: list[Evidence] = []
    for h in hosts[:3]:
        if cancelled():
            break
        assets += tools.get_asset_context(h)
    step(2, "execute_tools", "get_asset_context", assets, f"{len(assets)} asset records")
    kb = [] if cancelled() else tools.search_knowledge(events[0].title if events else "triage", limit=3)
    step(3, "retrieve", "search_knowledge", kb, f"{len(kb)} knowledge hits")
    if cancelled():
        return Outcome(None, RunStatus.CANCELLED, steps)
    claims = [Claim(text=f"Alert evidence: {e.title}", evidence_ids=[e.id], support="direct") for e in events[:3]]
    claims += [Claim(text=f"Threat intel: {e.title}", evidence_ids=[e.id], support="corroborating") for e in intel[:2]]
    result = InvestigationResult(
        verdict="true_positive" if intel else "insufficient_evidence",
        confidence=0.7 if intel else 0.4,
        summary="Deterministic stub investigation (AI plane not installed): summarized alert evidence and intel matches.",
        claims=claims,
        unknowns=["No LLM analysis was performed (stub)."],
        next_steps=["Review linked evidence", "Escalate to a case if suspicious"],
        proposed_actions=[],
    )
    return Outcome(result, RunStatus.DEGRADED, steps, [ModelUsage(provider="stub", model="deterministic", degraded=True)])


def get_investigator() -> tuple[Investigator, str]:
    try:
        from tp_investigations import run_investigation_full  # type: ignore[import-not-found]

        def run(ctx: RunContext, tools: EvidenceTools, **kw: Any) -> Outcome:
            o = run_investigation_full(ctx, tools, **kw)
            return Outcome(
                result=o.result, status=RunStatus(o.status), steps=list(o.steps), usage=list(o.usage),
                prompt_version=o.prompt_version, retrieval_version=o.retrieval_version, error=o.error,
                security_events=list(getattr(o, "security_events", []) or []),
            )

        return run, "tp_investigations"
    except ImportError:
        return stub_investigation, "stub"


__all__ = [
    "ActionProposal", "Entity", "FallbackIntel", "Outcome", "get_intel_provider", "get_investigator",
    "get_scorer", "stub_investigation", "stub_score",
]
