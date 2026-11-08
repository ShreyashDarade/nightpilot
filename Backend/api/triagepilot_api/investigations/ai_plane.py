"""Adapter to the AI plane (owned by proj-hit-b3) with guarded imports and local fallbacks.

Real modules (when present): ``triagepilot.risk_engine.score``, ``triagepilot.investigations.run_investigation_full``,
``triagepilot.enrichment.OfflineIntelProvider``. Until they are installed the stubs below keep the API fully
functional: a valid ScoreResult and a deterministic investigation. Threat intel has no stub: it is the real offline datasets or an explicit 'unavailable'.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from triagepilot_schemas import (
    ActionProposal,
    Claim,
    Entity,
    Evidence,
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
        import triagepilot.risk_engine  # type: ignore[import-not-found]

        policy = getattr(triagepilot.risk_engine, "DEFAULT_POLICY", None)
        if policy is not None:
            return triagepilot.risk_engine.score, policy, "tp_risk_engine"
    except ImportError:
        pass
    return stub_score, STUB_POLICY, "stub"


# ----------------------------------------------------------------------------- enrichment (intel)


class _LazyOfflineIntel:
    """``triagepilot.enrichment.OfflineIntelProvider`` built on FIRST LOOKUP, not at start-up. The provider verifies its datasets when it is constructed, so building it eagerly would make a
    missing dataset fail every caller that merely holds an ``Enrichment`` (the ingest path) instead of only the lookups that need intel. A failed construction is not remembered: the
    next lookup tries again, so restoring the dataset heals the process without a restart.

    ONE instance per process (``get_intel_provider``): constructing the provider re-reads and re-parses the whole KEV catalog (about 1,500 pydantic objects), which used to happen on every
    lookup that missed the 15-minute observation cache, up to 400 times for one cold GET /v1/intel/iocs. The provider is rebuilt only when the dataset directory or its MANIFEST.json
    changes (a fetch rewrites the manifest), so a refreshed dataset is still picked up without a restart."""

    def __init__(self) -> None:
        self._provider: Any = None
        self._signature: tuple[str, int, int] | None = None
        self._lock = threading.Lock()

    @staticmethod
    def _current_signature() -> tuple[str, int, int] | None:
        """(dataset directory, MANIFEST.json mtime, size): what a refresh changes. None when the directory cannot be found (the construction below then raises the real error)."""
        try:
            from triagepilot.enrichment.datasets import datasets_dir

            d = datasets_dir()
            st = (d / "MANIFEST.json").stat()
            return str(d), st.st_mtime_ns, st.st_size
        except Exception:  # noqa: BLE001 - DatasetUnavailable / OSError: not a signature, the constructor reports it
            return None

    def _get(self) -> Any:  # noqa: ANN401
        sig = self._current_signature()
        if self._provider is None or sig != self._signature:
            with self._lock:
                if self._provider is None or sig != self._signature:
                    from triagepilot.enrichment import OfflineIntelProvider

                    self._provider = None  # a failed rebuild must not leave the old datasets answering
                    self._provider = OfflineIntelProvider()  # raises triagepilot.enrichment.DatasetUnavailable when a dataset is missing or fails its checksum
                    self._signature = sig
        return self._provider

    def lookup(self, indicator: str) -> list[Any]:
        return self._get().lookup(indicator)


_INTEL = _LazyOfflineIntel()


def get_intel_provider() -> Any:
    """The offline intel provider over the fetched, checksummed datasets (CISA KEV, ATT&CK). There is no stub and no sample list behind it: when a dataset is missing or does not match
    its recorded checksum a lookup raises ``triagepilot.enrichment.DatasetUnavailable``, and the API answers 503 ``INTEL_UNAVAILABLE`` (see ``core.errors``) or, while scoring an alert,
    records that the score was made without intel (``score_inputs.intel_status``). The same object every time (built once, see ``_LazyOfflineIntel``)."""
    return _INTEL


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
    cost_complete: bool = True  # False when any call had an unknown price: max_cost_usd was not enforceable for the run


Investigator = Callable[..., Outcome]


def stub_investigation(
    ctx: RunContext, tools: EvidenceTools, *, on_step: Callable[[RunStep], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None, gateway: Any = None,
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
        from triagepilot.investigations import run_investigation_full  # type: ignore[import-not-found]

        def run(ctx: RunContext, tools: EvidenceTools, **kw: Any) -> Outcome:
            o = run_investigation_full(ctx, tools, **kw)
            return Outcome(
                result=o.result, status=RunStatus(o.status), steps=list(o.steps), usage=list(o.usage),
                prompt_version=o.prompt_version, retrieval_version=o.retrieval_version, error=o.error,
                security_events=list(getattr(o, "security_events", []) or []),
                cost_complete=bool(getattr(o, "cost_complete", True)),
            )

        return run, "tp_investigations"
    except ImportError:
        return stub_investigation, "stub"


__all__ = [
    "ActionProposal", "Entity", "Outcome", "get_intel_provider", "get_investigator",
    "get_scorer", "stub_investigation", "stub_score",
]


# ----------------------------------------------------------------------------- Phase 2: hunt suggestions + report narration

import re as _re  # noqa: E402

from triagepilot_schemas import AlertSummary, HuntFilters, HuntQuery, HuntSuggestion, VerifierReport  # noqa: E402

_CITE = _re.compile(r"\[([A-Za-z0-9_.:\-]+)\]")


def verify_summary(text: str, facts: dict[str, Any], evidence_ids: set[str]) -> VerifierReport:
    """API-side check, applied to ANY narrator: cited metric keys must exist in facts, cited ids in the evidence set."""
    cites = _CITE.findall(text)
    invalid = sorted({c for c in cites if c not in facts and c not in evidence_ids})
    sentences = [s for s in _re.split(r"(?<=[.!?])\s+", text.strip()) if s.strip()]
    cited_sentences = sum(1 for s in sentences if _CITE.search(s))
    validity = 1.0 if not cites else round((len(cites) - len([c for c in cites if c in invalid])) / len(cites), 3)
    coverage = 1.0 if not sentences else round(cited_sentences / len(sentences), 3)
    violations = [] if cites else ["summary cites nothing"]
    return VerifierReport(passed=not invalid and coverage >= 0.8 and bool(cites), citation_validity=validity,
                          claim_support_coverage=coverage, invalid_evidence_ids=invalid, policy_violations=violations)


def fallback_narrate(report_type: str, facts: dict[str, Any], evidence: list[Evidence]) -> tuple[str, VerifierReport]:
    """Deterministic narrator used when the AI plane has none: states only what the facts contain, cites each key."""
    sents: list[str] = []

    def add(text: str, *keys: str) -> None:
        if all(k in facts for k in keys):
            sents.append(text.format(**{k.replace(".", "_"): facts[k] for k in keys}) + " " + "".join(f"[{k}]" for k in keys) + ".")

    if report_type == "incident":
        add("Case '{case_title}' is {case_status} with severity {case_severity}", "case.title", "case.status", "case.severity")
        add("The timeline holds {timeline_count} recorded events", "timeline.count")
        add("{actions_executed} response action(s) were executed and {actions_pending} are pending", "actions.executed", "actions.pending")
        add("{alerts_count} alert(s) are linked to the case", "alerts.count")
    else:
        add("{metrics_alerts_ingested} alert(s) were ingested in the window", "metrics.alerts_ingested")
        add("{metrics_alerts_by_priority_critical} critical and {metrics_alerts_by_priority_high} high priority alert(s) were raised",
            "metrics.alerts_by_priority.critical", "metrics.alerts_by_priority.high")
        add("{metrics_investigations_total} AI investigation(s) ran", "metrics.investigations_total")
        add("{metrics_cases_opened} case(s) were opened and {metrics_cases_closed} closed", "metrics.cases_opened", "metrics.cases_closed")
        add("{metrics_sla_breaches} SLA breach(es) were recorded", "metrics.sla_breaches")
        add("{metrics_pages_sent} page(s) were sent", "metrics.pages_sent")
    if not sents:
        sents.append("No computable facts were provided for this report.")
    text = " ".join(sents)
    return text, verify_summary(text, facts, {e.id for e in evidence})


def get_narrator() -> tuple[Callable[[str, dict[str, Any], list[Evidence]], tuple[str, VerifierReport]], str]:
    try:
        from triagepilot.investigations import narrate_report  # type: ignore[import-not-found]

        return narrate_report, "tp_investigations"
    except ImportError:
        return fallback_narrate, "fallback"


def fallback_suggest(recent_techniques: list[str], recent_alerts: list[AlertSummary], **_unused: Any) -> list[HuntSuggestion]:
    from datetime import timedelta

    now = datetime.now(UTC)
    out = []
    for tech in recent_techniques[:6]:
        based = [a.id for a in recent_alerts if tech in a.attack_techniques][:5]
        out.append(HuntSuggestion(
            title=f"Hunt for {tech} activity across all hosts",
            rationale=f"{tech} appeared in {len(based) or 'recent'} alert(s) in the last 7 days; look for related events on other assets.",
            query=HuntQuery(filters=HuntFilters(technique=tech), window_from=now - timedelta(days=7), window_to=now, group_by="host"),
            techniques=[tech], based_on=based))
    return out


def get_hunt_suggester_detailed() -> Callable[..., tuple[list[HuntSuggestion], list[ModelUsage]]]:
    """(suggestions, usage): usage is empty when no model ranked, so hosted ranking can be metered like every other purpose."""
    try:
        from triagepilot.investigations import suggest_hunts_detailed  # type: ignore[import-not-found]

        return suggest_hunts_detailed
    except ImportError:
        plain = get_hunt_suggester()
        return lambda *a, **kw: (plain(*a, **kw), [])


def get_hunt_suggester() -> Callable[..., list[HuntSuggestion]]:
    try:
        from triagepilot.investigations import suggest_hunts  # type: ignore[import-not-found]

        return suggest_hunts
    except ImportError:
        return fallback_suggest
