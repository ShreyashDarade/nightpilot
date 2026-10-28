"""Constrained investigation workflow, hunt suggestions and report narration."""

from .hunts import suggest_hunts, suggest_hunts_detailed, validate_hunt_query
from .outcome import InvestigationCancelled, InvestigationFailed, InvestigationOutcome
from .prompts import PROMPT_VERSION
from .reports import NarrationResult, narrate_report, narrate_report_detailed, verify_narrative
from .verifier import verify
from .workflow import (
    TEMPLATES,
    get_default_gateway,
    run_investigation,
    run_investigation_full,
    set_default_gateway,
)

__all__ = [
    "PROMPT_VERSION",
    "TEMPLATES",
    "InvestigationCancelled",
    "InvestigationFailed",
    "InvestigationOutcome",
    "NarrationResult",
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
