"""Constrained investigation workflow. Entry points: run_investigation / run_investigation_full."""

from .outcome import InvestigationCancelled, InvestigationFailed, InvestigationOutcome
from .prompts import PROMPT_VERSION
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
    "get_default_gateway",
    "run_investigation",
    "run_investigation_full",
    "set_default_gateway",
    "verify",
]
