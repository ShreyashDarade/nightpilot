"""Deterministic risk score: score = sum(w_i * v_i) / sum(w_i for observed i)  (spec 7.1).

Missing components are excluded from both numerator and denominator, never treated as 0, and surface
via `missing_inputs` and `completeness`. The LLM never touches this module.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from triagepilot_schemas import Priority, ScoreComponent, ScoreInputs, ScorePolicy, ScoreResult

from . import components as C
from .policy import DEFAULT_POLICY, PRIORITY_ORDER, priority_rank

LOW_COMPLETENESS = 0.6


def score(
    inputs: ScoreInputs,
    policy: ScorePolicy | None = None,
    *,
    computed_at: datetime | None = None,
) -> ScoreResult:
    policy = policy or DEFAULT_POLICY
    comps: list[ScoreComponent] = []
    missing: list[str] = []
    reasons: list[str] = []
    num = den = total_w = 0.0

    for name, fn in C.COMPONENTS.items():
        w = float(policy.weights.get(name, 0.0))
        if w <= 0:
            continue
        total_w += w
        d = fn(inputs)
        comps.append(
            ScoreComponent(
                name=name,  # type: ignore[arg-type]
                weight=w,
                value=d.value,
                reason_codes=list(d.reason_codes),
                evidence_ids=list(d.evidence_ids),
            )
        )
        if d.value is None:
            missing.append(name)
            reasons.append(f"missing:{name}")
        else:
            num += w * d.value
            den += w

    if den > 0:
        raw = num / den
    else:
        raw = 0.0
        reasons.append("no_observed_inputs")
    raw = round(max(0.0, min(100.0, raw)), 2)
    completeness = round(den / total_w, 4) if total_w > 0 else 0.0
    if completeness < LOW_COMPLETENESS:
        reasons.append("low_data_completeness")

    base_priority = _label(raw, policy)
    priority = base_priority
    for idx, rule in enumerate(policy.min_priority_rules):
        if _rule_matches(rule, inputs):
            target = Priority(rule["min"])
            rid = rule.get("id", f"rule_{idx}")
            if priority_rank(target) > priority_rank(priority):
                priority = target
                reasons.append(f"override:min_priority:{target.value}:{rid}")

    reasons.insert(0, f"priority:{priority.value}")
    return ScoreResult(
        score=raw,
        priority=priority,
        completeness=completeness,
        components=comps,
        missing_inputs=missing,
        reason_codes=reasons,
        policy_version=policy.version,
        computed_at=computed_at or datetime.now(UTC),
    )


def is_reproducible(inputs: ScoreInputs, policy: ScorePolicy, recorded: ScoreResult) -> bool:
    """FR-007: recompute from recorded inputs + policy and compare everything but the timestamp."""
    fresh = score(inputs, policy, computed_at=recorded.computed_at)
    return fresh.model_dump(mode="json") == recorded.model_dump(mode="json")


def _label(raw: float, policy: ScorePolicy) -> Priority:
    for p in reversed(PRIORITY_ORDER):  # critical first
        t = policy.thresholds.get(p)
        if t is not None and raw >= t:
            return p
    return Priority.INFO


def _rule_matches(rule: dict[str, Any], inputs: ScoreInputs) -> bool:
    conds = 0
    if "technique" in rule:
        conds += 1
        if not any(t == rule["technique"] or t.startswith(rule["technique"] + ".") for t in C.all_techniques(inputs)):
            return False
    if "event_type" in rule:
        conds += 1
        if not any(e.event_type == rule["event_type"] for e in inputs.events):
            return False
    if "field" in rule:
        conds += 1
        want = rule.get("equals", True)
        if not any(C._lookup(e, rule["field"]) == want for e in inputs.events):
            return False
    if rule.get("known_exploited"):
        conds += 1
        if not C.known_exploited(inputs):
            return False
    if "asset_criticality_gte" in rule:
        conds += 1
        crit = C.max_asset_criticality(inputs)
        if crit is None or crit < rule["asset_criticality_gte"]:
            return False
    if "intel_confidence_gte" in rule:
        conds += 1
        if not any(o.confidence >= rule["intel_confidence_gte"] for o in inputs.intel_matches):
            return False
    if rule.get("privileged_identity"):
        conds += 1
        if not C.has_privileged_identity(inputs):
            return False
    return conds > 0  # an empty rule never matches
