"""The collector's runtime: producers -> one bounded queue -> one shipper -> the API, with a heartbeat to the API and a health endpoint.

* BACKPRESSURE: the queue is bounded. When the API is slow or down the shipper keeps the batch it holds, the queue fills, and each producer blocks in ``emit`` (the Docker stream is simply not read,
  the log file is not read further). Nothing is dropped and nothing grows without limit.
* RETRIES: 429 / 5xx (the API's 503 SERVICE_BUSY and CONNECTOR_UNAVAILABLE included) / network errors back off 1 s, 2 s, 4 s ... 60 s with jitter and honour Retry-After; the SAME batch is sent again
  with the same Idempotency-Key. A refused sign-in or a missing permission waits 30 s .. 300 s and is reported, never retried in a tight loop. A batch the API refuses as content (400/413/422) is split in halves
  until the one event that is refused is found; that event is dropped and counted (its content is never logged).
* CURSORS: after a batch is accepted (or its poison events dropped) the cursor of each producer moves to the last event of that producer in the batch, on disk, atomically. Restarting never skips an
  event and a re-sent event is the same payload, which ingest de-duplicates.
"""

from __future__ import annotations

import logging
import queue
import random
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol

from .api import ApiClient, Outcome
from .common import Emit, Item, SourceStatus
from .cursors import CursorStore
from .settings import CollectorSettings

log = logging.getLogger("tp.agent_collector")

MAX_BACKOFF_S = 60.0
AUTH_BACKOFF_S = (30.0, 60.0, 120.0, 300.0)


class Source(Protocol):
    name: str
    status: SourceStatus

    def run(self, emit: Emit, stop: threading.Event) -> None: ...


class Collector:
    def __init__(self, settings: CollectorSettings, api: ApiClient, sources: list[Source], cursors: CursorStore, *, version: str = "agent-collector-1.0.0",
                 sleep: Callable[[float], None] | None = None):
        self._s, self._api, self._sources, self._cursors, self.version = settings, api, sources, cursors, version
        self._q: queue.Queue[Item] = queue.Queue(maxsize=settings.queue_max)
        self.stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.started_at = datetime.now(UTC)
        self._lock = threading.Lock()
        self.ship_state = "idle"  # idle | ok | retrying | auth_failed | forbidden
        self.last_ship_at: datetime | None = None
        self.last_ship_error: str | None = None
        self.consecutive_failures = 0
        self.shipped_total = self.duplicates_total = self.rejected_total = self.dropped_total = self.batches_total = 0
        self.heartbeat_ok_at: datetime | None = None
        self.heartbeat_error: str | None = None
        self._wait = sleep or (lambda s: self.stop.wait(s))

    # -- producers ------------------------------------------------------------------------------------------------------------------------------------------------

    def _emit(self, item: Item) -> bool:
        while not self.stop.is_set():
            try:
                self._q.put(item, timeout=0.5)  # blocks while the queue is full: that is the backpressure
                return True
            except queue.Full:
                continue
        return False

    def _produce(self, source: Source) -> None:
        try:
            source.run(self._emit, self.stop)
        except Exception:  # noqa: BLE001 - one producer's defect must not stop the others; the health endpoint shows it
            log.exception("producer %s stopped", source.name)
            source.status.error("crashed")

    # -- shipper ---------------------------------------------------------------------------------------------------------------------------------------------------

    def _collect(self) -> list[Item]:
        batch: list[Item] = []
        size = 0
        deadline = 0.0
        while not self.stop.is_set():
            timeout = 0.25 if not batch else deadline - time.monotonic()
            if batch and timeout <= 0:
                return batch
            try:
                item = self._q.get(timeout=timeout)
            except queue.Empty:
                if batch:
                    return batch
                continue
            if not batch:
                deadline = time.monotonic() + self._s.flush_s
            batch.append(item)
            size += item.size
            if len(batch) >= self._s.batch_events or size >= self._s.batch_bytes:
                return batch
        return []  # stopping: what was taken is not shipped and its cursor is not stored, so the next start reads it again

    def _backoff(self, attempt: int, retry_after: float | None) -> float:
        base = min(2.0 ** min(attempt, 6), MAX_BACKOFF_S)
        return max(retry_after or 0.0, base * (0.5 + random.random() / 2))  # noqa: S311 - jitter, not security

    def _record(self, out: Outcome) -> None:
        with self._lock:
            if out.kind == "ok":
                self.ship_state, self.last_ship_error, self.consecutive_failures = "ok", None, 0
                self.last_ship_at = datetime.now(UTC)
            else:
                self.consecutive_failures += 1
                self.last_ship_error = out.category or out.kind
                self.ship_state = {"auth": "auth_failed", "forbidden": "forbidden"}.get(out.kind, "retrying")

    def _deliver(self, batch: list[Item]) -> bool:
        """Send the batch until the API has dealt with every event in it. False only when the collector is stopping first."""
        attempt = 0
        while not self.stop.is_set():
            out = self._api.post_events([i.raw for i in batch])
            self._record(out)
            if out.kind == "ok":
                rejected = out.data.get("rejected") or []
                with self._lock:
                    self.batches_total += 1
                    self.shipped_total += int(out.data.get("accepted") or 0)
                    self.duplicates_total += int(out.data.get("duplicates") or 0)
                    self.rejected_total += len(rejected)
                if rejected:
                    log.warning("the API rejected %d event(s) of a batch: codes %s", len(rejected), sorted({str(r.get("code")) for r in rejected if isinstance(r, dict)}))
                return True
            if out.kind == "poison":
                if len(batch) > 1:
                    mid = len(batch) // 2
                    return self._deliver(batch[:mid]) and self._deliver(batch[mid:])
                with self._lock:
                    self.dropped_total += 1
                log.error("an event was refused by the API (%s) and dropped; source %s", out.category, batch[0].source)
                return True
            if out.kind in ("auth", "forbidden"):
                delay = AUTH_BACKOFF_S[min(attempt, len(AUTH_BACKOFF_S) - 1)]
            else:
                delay = self._backoff(attempt, out.retry_after)
            attempt += 1
            log.warning("delivery to the API failed (%s); retrying in %.0f s", out.category or out.kind, delay)
            self._wait(delay)
        return False

    def _ship_loop(self) -> None:
        while not self.stop.is_set():
            batch = self._collect()
            if not batch:
                continue
            if self._deliver(batch):
                last: dict[str, Any] = {}
                for item in batch:
                    last[item.source] = item.pos
                self._cursors.commit(last)

    # -- heartbeat -------------------------------------------------------------------------------------------------------------------------------------------------

    def heartbeat_payload(self) -> dict[str, Any]:
        with self._lock:
            ship = {"ship_state": self.ship_state, "last_ship_at": self.last_ship_at.isoformat() if self.last_ship_at else None, "shipped_total": self.shipped_total,
                    "queue_depth": self._q.qsize()}
        return {"collector_id": self._s.collector_id, "version": self.version, "started_at": self.started_at.isoformat(),
                "sources": [{k: v for k, v in src.status.snapshot().items() if k != "skipped_total"} for src in self._sources], **ship}

    def _heartbeat_loop(self) -> None:
        while not self.stop.is_set():
            out = self._api.heartbeat(self.heartbeat_payload())
            with self._lock:
                if out.kind == "ok":
                    self.heartbeat_ok_at, self.heartbeat_error = datetime.now(UTC), None
                else:
                    self.heartbeat_error = out.category or out.kind
            self.stop.wait(self._s.heartbeat_s)

    # -- health ----------------------------------------------------------------------------------------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        with self._lock:
            ship = {"state": self.ship_state, "last_ship_at": self.last_ship_at.isoformat() if self.last_ship_at else None, "last_error": self.last_ship_error,
                    "consecutive_failures": self.consecutive_failures, "batches": self.batches_total, "shipped": self.shipped_total, "duplicates": self.duplicates_total,
                    "rejected": self.rejected_total, "dropped": self.dropped_total, "queue_depth": self._q.qsize(), "queue_max": self._s.queue_max}
            hb = {"last_ok_at": self.heartbeat_ok_at.isoformat() if self.heartbeat_ok_at else None, "last_error": self.heartbeat_error}
        return {"collector_id": self._s.collector_id, "version": self.version, "started_at": self.started_at.isoformat(), "sources": [s.status.snapshot() for s in self._sources],
                "shipper": ship, "heartbeat": hb}

    def alive(self) -> bool:
        return not self.stop.is_set() and bool(self._threads) and all(t.is_alive() for t in self._threads)

    def ready(self) -> bool:
        if not self.alive():
            return False
        with self._lock:
            ship_ok = self.ship_state not in ("auth_failed", "forbidden") and self.consecutive_failures < 3
        return ship_ok and all(s.status.state != "error" for s in self._sources)

    # -- lifecycle -------------------------------------------------------------------------------------------------------------------------------------------------

    def start(self) -> None:
        for src in self._sources:
            self._threads.append(threading.Thread(target=self._produce, args=(src,), name=f"src-{src.name}", daemon=True))
        self._threads.append(threading.Thread(target=self._ship_loop, name="shipper", daemon=True))
        self._threads.append(threading.Thread(target=self._heartbeat_loop, name="heartbeat", daemon=True))
        for t in self._threads:
            t.start()

    def shutdown(self, timeout: float = 10.0) -> None:
        self.stop.set()
        for t in self._threads:
            t.join(timeout=timeout)
