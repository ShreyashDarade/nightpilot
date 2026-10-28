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
        return round(sum(u.cost_usd for u in self.usage), 6)

    @property
    def degraded(self) -> bool:
        return self.status == RunStatus.DEGRADED or any(u.degraded for u in self.usage)
