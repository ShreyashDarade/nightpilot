"""Deterministic risk score: score = sum(w_i * v_i) / sum(w_i for observed i)  (spec 7.1).

Missing components are excluded from both numerator and denominator, never treated as 0, and surface
via `missing_inputs` and `completeness`. The LLM never touches this module.
"""

from __future__ import annotations

from datetime import UTC, datetime

from triagepilot_schemas import Priority, ScoreComponent, ScoreInputs, ScorePolicy, ScoreResult

from . import components as C
from .policy import DEFAULT_POLICY, PRIORITY_ORDER, priority_rank
from .rules import dampening_matches, rule_matches, validate_dampening, validate_rule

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
    guard_routes_review = False
    if (
        policy.high_requires_completeness is not None
        and completeness < policy.high_requires_completeness
        and priority_rank(base_priority) > priority_rank(Priority.MEDIUM)
    ):
        # Completeness guard (1.4): a High/Critical that comes only from the score, on too little observed input, is capped at Medium and goes to a
        # human. Forced rules below still apply, so a structural signal is never lost to the guard.
        reasons.append(f"guard:completeness_cap:{base_priority.value}")
        base_priority = Priority.MEDIUM
        guard_routes_review = True
    priority = base_priority
    for idx, rule in enumerate(policy.min_priority_rules):
        rid = rule.get("id", f"rule_{idx}")
        if validate_rule(rule):
            reasons.append(f"invalid_rule:{rid}")  # never fires; surfaced so a bad policy is noticed
            continue
        if rule_matches(rule, inputs):
            target = Priority(rule["min"])
            if priority_rank(target) > priority_rank(priority):
                priority = target
                reasons.append(f"override:min_priority:{target.value}:{rid}")

    dampened = False
    for idx, rule in enumerate(policy.dampening_rules):
        rid = rule.get("id", f"dampening_{idx}")
        if validate_dampening(rule):
            reasons.append(f"invalid_dampening:{rid}")  # never fires; surfaced so a bad policy is noticed
            continue
        cap = Priority(rule["max_priority"])
        if priority != Priority.CRITICAL and priority_rank(priority) > priority_rank(cap) and dampening_matches(rule, inputs):
            # A cap, never a suppression: Critical is never dampened, the result stays visible at `max_priority`, and it goes to a human.
            reasons.append(f"dampened:{rid}:{priority.value}->{cap.value}")
            priority = cap
            dampened = True
    if guard_routes_review or dampened:
        reasons.append("route:human_review")

    # No silent drop: a low-ranked alert we are also unsure about goes to a human, never to auto-suppression.
    medium_floor = policy.thresholds.get(Priority.MEDIUM, 0.0)
    if completeness < LOW_COMPLETENESS and (
        priority_rank(priority) < priority_rank(Priority.MEDIUM) and (raw < medium_floor or den == 0)
    ):
        reasons.append("review:low_score_low_completeness")
        reasons.append("route:human_review")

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


def needs_human_review(result: ScoreResult) -> bool:
    """True when the alert must go to the human-review queue and must never be auto-suppressed."""
    return "route:human_review" in result.reason_codes
