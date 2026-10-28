"""In-process interfaces between the backend and the AI plane.

Backend implements EvidenceTools (tenant-scoped, read-only). AI implements the two entry points.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from .models import (
    Evidence,
    IntelObservation,
    InvestigationResult,
    RunContext,
    RunStep,
    ScoreInputs,
    ScorePolicy,
    ScoreResult,
)


class EvidenceTools(Protocol):
    """Read-only tools the investigation workflow may call. Implemented by the backend.

    Every method is already bound to one tenant; implementations must ignore any tenant hint
    in arguments and enforce the bound tenant server-side. Every returned record is registered
    as Evidence so it can be cited.
    """

    def get_alert_events(self, alert_id: str) -> list[Evidence]: ...

    def search_events(
        self, *, entity: str | None = None, text: str | None = None, window_minutes: int = 60, limit: int = 50
    ) -> list[Evidence]: ...

    def get_asset_context(self, entity_value: str) -> list[Evidence]: ...

    def lookup_intel(self, indicator: str) -> list[Evidence]: ...

    def search_knowledge(self, query: str, limit: int = 8) -> list[Evidence]:
        """Runbooks / prior approved cases via hybrid retrieval (AI owns the retriever; backend owns storage)."""
        ...

    def get_evidence(self, evidence_id: str) -> Evidence | None: ...


StepCallback = Callable[[RunStep], None]
CancelCheck = Callable[[], bool]


class Investigator(Protocol):
    def __call__(
        self,
        ctx: RunContext,
        tools: EvidenceTools,
        *,
        on_step: StepCallback | None = None,
        is_cancelled: CancelCheck | None = None,
    ) -> InvestigationResult: ...


class RiskScorer(Protocol):
    def __call__(self, inputs: ScoreInputs, policy: ScorePolicy) -> ScoreResult: ...


class IntelProvider(Protocol):
    def lookup(self, indicator: str) -> list[IntelObservation]: ...


__all__ = [
    "CancelCheck",
    "EvidenceTools",
    "IntelProvider",
    "Investigator",
    "RiskScorer",
    "StepCallback",
]
