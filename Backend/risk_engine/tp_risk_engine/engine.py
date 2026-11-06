"""Deterministic risk score: score = sum(w_i * v_i) / sum(w_i for observed i)  (spec 7.1).

Missing components are excluded from both numerator and denominator, never treated as 0, and surface
via `missing_inputs` and `completeness`. The LLM never touches this module.
"""

from __future__ import annotations

from datetime import datetime

from triagepilot_schemas import ScoreInputs, ScorePolicy, ScoreResult

from .incremental import LOW_COMPLETENESS, AlertScoreState
from .incremental import _label as _label
from .policy import DEFAULT_POLICY

__all__ = ["LOW_COMPLETENESS", "_label", "is_reproducible", "needs_human_review", "score"]


def score(
    inputs: ScoreInputs,
    policy: ScorePolicy | None = None,
    *,
    computed_at: datetime | None = None,
) -> ScoreResult:
    """Score an alert from all of its events. Implemented on `AlertScoreState` (one pass over the events, then the score from the aggregates); a caller that scores the SAME
    alert again and again as occurrences arrive should keep the state and call `AlertScoreState.add_event` for the new event only: same result, O(1) per event."""
    policy = policy or DEFAULT_POLICY
    state = AlertScoreState.new(policy)
    for ev in inputs.events:
        state.add_event(ev)
    return state.score(policy, asset_context=inputs.asset_context, intel_matches=inputs.intel_matches, computed_at=computed_at)


def is_reproducible(inputs: ScoreInputs, policy: ScorePolicy, recorded: ScoreResult) -> bool:
    """FR-007: recompute from recorded inputs + policy and compare everything but the timestamp."""
    fresh = score(inputs, policy, computed_at=recorded.computed_at)
    return fresh.model_dump(mode="json") == recorded.model_dump(mode="json")


def needs_human_review(result: ScoreResult) -> bool:
    """True when the alert must go to the human-review queue and must never be auto-suppressed."""
    return "route:human_review" in result.reason_codes
