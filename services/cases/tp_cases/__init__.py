"""Case lifecycle rules (FR-011): allowed transitions, SLA timers, before/after diffs."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "open": {"in_progress", "contained", "resolved", "closed"},
    "in_progress": {"open", "contained", "resolved", "closed"},
    "contained": {"in_progress", "resolved", "closed"},
    "resolved": {"open", "in_progress", "closed"},
    "closed": {"open", "in_progress"},  # a reopen: always with a reason, on the timeline, with a fresh SLA clock
}
ACTIVE = {"open", "in_progress", "contained"}


def is_reopen(current: str, new: str) -> bool:
    return current in {"resolved", "closed"} and new in {"open", "in_progress"}


def needs_reason(current: str, new: str) -> bool:
    """A reason is mandatory for the moves that change the case's standing: closing it and bringing it back."""
    return new == "closed" or is_reopen(current, new)

SLA_HOURS = {"critical": 4, "high": 8, "medium": 24, "low": 72, "informational": 168}


class InvalidTransition(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def sla_due(severity: str, created_at: datetime) -> datetime:
    return created_at + timedelta(hours=SLA_HOURS.get(severity, 24))


def check_transition(current: str, new: str, closure_reason: str | None) -> None:
    if new == current:
        return
    if new not in ALLOWED_TRANSITIONS.get(current, set()):
        raise InvalidTransition(f"cannot move case from '{current}' to '{new}'")
    if new == "closed" and not (closure_reason and closure_reason.strip()):
        raise InvalidTransition("closure_reason is required to close a case")


def diff(before: dict[str, Any], after: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return only the changed keys as (before, after)."""
    keys = [k for k in after if before.get(k) != after.get(k)]
    return {k: before.get(k) for k in keys}, {k: after.get(k) for k in keys}


def event_type_for_changes(changed: set[str], *, reopen: bool = False) -> str:
    if reopen:
        return "reopened"
    if "status" in changed:
        return "status_changed"
    if "severity" in changed:
        return "severity_changed"
    if "owner_id" in changed:
        return "owner_changed"
    return "updated"
