"""What a run produces beyond the bare InvestigationResult: status, steps, usage, audit-worthy security events."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from triagepilot_schemas import Evidence, InvestigationResult, ModelUsage, RunStatus, RunStep


class InvestigationCancelled(Exception):
    """Raised by run_investigation() (not _full) when the run was cancelled."""


class InvestigationFailed(Exception):
    """Controlled failure: e.g. model output still invalid after the single bounded repair."""

    def __init__(self, message: str, outcome: InvestigationOutcome | None = None):
        super().__init__(message)
        self.outcome = outcome


@dataclass
class InvestigationOutcome:
    status: RunStatus
    result: InvestigationResult | None
    steps: list[RunStep] = field(default_factory=list)
    usage: list[ModelUsage] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)  # tenant-validated evidence the run used
    prompt_version: str = ""
    retrieval_version: str = ""
    error: str | None = None
    notes: list[str] = field(default_factory=list)
    # Items the backend should write as security audit events (redactions, foreign evidence, blocked tools, ...).
    security_events: list[dict[str, Any]] = field(default_factory=list)
    # Restricted: raw model text kept only for a controlled failure, for authorized operators.
    raw_model_output: str | None = None
    retrieval_records: list[dict[str, Any]] = field(default_factory=list)

    @property
    def total_cost_usd(self) -> float:
        """Sum of the KNOWN call costs. A call with an unknown price (cost_usd is None) adds nothing: see `cost_complete`."""
        return round(sum(u.cost_usd or 0.0 for u in self.usage), 6)

    @property
    def cost_label(self) -> str:
        """Human text for the run's cost: "unmetered" when no price was known, never "$0" for a paid call."""
        from triagepilot.model_gateway import cost_summary

        return cost_summary(self.usage).label

    @property
    def cost_complete(self) -> bool:
        """False when any call's price was unknown, so the total is a lower bound and the UI should say "unmetered"."""
        return all(u.cost_usd is not None for u in self.usage)

    @property
    def degraded(self) -> bool:
        return self.status == RunStatus.DEGRADED or any(u.degraded for u in self.usage)
