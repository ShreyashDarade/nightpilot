"""AI verdicts are ADVISORY. This module is the single readable statement of that policy for the backend and the UI.

Why: the held-out evaluation has not met release gate 4 (critical recall 0.70 on test) and no human has reviewed the evaluation labels. Until a
calibration is adopted, re-measured and reviewed, a model's verdict may inform an analyst but must never decide anything on its own:

  * priority comes from the deterministic risk score and its forced rules (`triagepilot.risk_engine`), which this package never imports or alters;
  * a model verdict, summary or proposed action never closes, suppresses, snoozes or de-escalates an alert or incident (the workflow has no such
    action type, and the verifier additionally refuses a verdict that contradicts the rules-based reading of the same evidence);
  * every AI verdict needs an analyst DISPOSITION (accept / amend / reject) before it counts for anything; actions are proposals that start in
    pending_approval.

`AISettings.ai_verdicts_advisory` (default True) is the tenant-level switch the backend reads; `advisory_policy()` is the contract the UI renders.
Switching the flag off removes the label only: this package has no automation to enable, so it never makes a model's verdict binding.
"""

from __future__ import annotations

from typing import Any

from triagepilot_schemas import AISettings

from .outcome import InvestigationOutcome

ADVISORY_VERSION = "advisory-1.0"
AI_VERDICTS_ADVISORY = True  # the default; AISettings.ai_verdicts_advisory overrides it per tenant

ADVISORY_RULES: tuple[str, ...] = (
    "Priority is set by the deterministic score and its forced rules, never by a model verdict.",
    "A model verdict, summary or proposed action never auto-closes, suppresses or de-escalates an alert or incident.",
    "Every AI verdict requires an analyst disposition (accept, amend or reject) before it is relied on.",
    "Proposed actions are proposals only: they start in pending_approval and need a human approval.",
)


def ai_verdicts_advisory(settings: AISettings | None = None) -> bool:
    """The tenant's `AISettings.ai_verdicts_advisory`, or the default (True) when there are no settings (deterministic-only runs)."""
    return AI_VERDICTS_ADVISORY if settings is None else settings.ai_verdicts_advisory


def advisory_policy(settings: AISettings | None = None) -> dict[str, Any]:
    """The machine-readable contract for the UI and the backend."""
    return {
        "version": ADVISORY_VERSION, "ai_verdicts_advisory": ai_verdicts_advisory(settings), "priority_source": "deterministic_score_and_forced_rules",
        "ai_may_auto_close": False, "ai_may_suppress": False, "ai_may_deescalate": False, "analyst_disposition_required": True,
        "dispositions": ["accept", "amend", "reject"], "rules": list(ADVISORY_RULES),
    }


def advisory_envelope(outcome: InvestigationOutcome, settings: AISettings | None = None) -> dict[str, Any]:
    """What to store beside a run's result: the flag, whether a disposition is owed, and the (unchanged) source of priority."""
    has_verdict = outcome.result is not None
    return {
        "version": ADVISORY_VERSION, "advisory": ai_verdicts_advisory(settings), "disposition_required": has_verdict,
        "disposition": None,  # filled by the analyst through the backend, never by this package
        "priority_source": "deterministic_score_and_forced_rules", "verdict_can_change_priority": False,
        "proposed_actions_require_approval": True,
        "verdict": outcome.result.verdict if has_verdict else None, "degraded": outcome.degraded,
    }
