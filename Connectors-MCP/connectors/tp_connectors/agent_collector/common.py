"""Shared types of the collector: the item that travels from a producer to the shipper and the status a producer reports."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass
class Item:
    """One event on its way to intake. ``pos`` is the producer's cursor AFTER this event: it is stored only when the API has accepted the event."""

    source: str
    pos: Any
    raw: dict[str, Any]
    size: int
    event_time: datetime


class SourceStatus:
    """What a producer tells the health endpoint and the API heartbeat. ``last_error`` is a short category, never a message that could hold a URL, a header or a secret."""

    def __init__(self, name: str, enabled: bool = True):
        self.name, self.enabled = name, enabled
        self.state = "idle" if enabled else "disabled"  # idle (nothing yet) | ok | error | disabled
        self.last_event_at: datetime | None = None  # event time of the newest event shipped
        self.last_read_at: datetime | None = None
        self.events_total = 0
        self.skipped_total = 0
        self.errors_total = 0
        self.last_error: str | None = None
        self._lock = threading.Lock()

    def ok(self) -> None:
        with self._lock:
            self.state, self.last_error = "ok", None

    def error(self, category: str) -> None:
        with self._lock:
            self.state, self.last_error, self.errors_total = "error", category[:40], self.errors_total + 1

    def read(self, event_time: datetime) -> None:
        with self._lock:
            self.events_total += 1
            self.last_read_at = datetime.now(UTC)
            if self.last_event_at is None or event_time > self.last_event_at:
                self.last_event_at = event_time

    def skip(self) -> None:
        with self._lock:
            self.skipped_total += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {"name": self.name, "state": self.state, "last_event_at": self.last_event_at.isoformat() if self.last_event_at else None,
                    "events_total": self.events_total, "skipped_total": self.skipped_total, "errors_total": self.errors_total, "last_error": self.last_error}


Emit = Callable[[Item], bool]  # False = the collector is stopping: the producer must return
