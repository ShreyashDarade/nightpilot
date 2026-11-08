"""Constrained investigation workflow, hunt suggestions and report narration."""

from .advisory import (
    ADVISORY_RULES,
    ADVISORY_VERSION,
    AI_VERDICTS_ADVISORY,
    advisory_envelope,
    advisory_policy,
    ai_verdicts_advisory,
)
from .hunts import suggest_hunts, suggest_hunts_detailed, validate_hunt_query
from .outcome import InvestigationCancelled, InvestigationFailed, InvestigationOutcome
from .prompts import PROMPT_VERSION
from .reports import NarrationResult, narrate_report, narrate_report_detailed, verify_narrative
from .verifier import verify
from .workflow import (
    TEMPLATE_NAMES,
    TEMPLATES,
    get_default_gateway,
    run_investigation,
    run_investigation_full,
    set_default_gateway,
)

__all__ = [
    "ADVISORY_RULES",
    "ADVISORY_VERSION",
    "AI_VERDICTS_ADVISORY",
    "PROMPT_VERSION",
    "TEMPLATES",
    "TEMPLATE_NAMES",
    "InvestigationCancelled",
    "InvestigationFailed",
    "InvestigationOutcome",
    "NarrationResult",
    "advisory_envelope",
    "advisory_policy",
    "ai_verdicts_advisory",
    "get_default_gateway",
    "narrate_report",
    "narrate_report_detailed",
    "run_investigation",
    "run_investigation_full",
    "set_default_gateway",
    "suggest_hunts",
    "suggest_hunts_detailed",
    "validate_hunt_query",
    "verify",
    "verify_narrative",
]
