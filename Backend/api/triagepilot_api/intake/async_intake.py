"""Asynchronous intake (``TP_INGEST_MODE=async``): the HTTP request only validates, preserves and enqueues; consumers normalize, score and correlate in batches.

Request side (``accept_batch``, the fast path, no per-tenant lock): validate the envelope, de-duplicate by payload hash (one query for the whole batch), store every new raw
payload (hash-addressed, FR-004) plus a ``raw_events`` row in state ``queued``, audit the batch, COMMIT, and only then publish one ``IntakeMessage`` per raw event to the
IntakeQueue (Redpanda/Kafka in production, in-process in dev). The reply is 202 with the same counts as the synchronous path. The database row is the durable record: a
publish that fails after the commit leaves the row ``queued`` and the sweeper re-publishes it, so an accepted event is never lost between commit and queue.

Consumer side (``IntakeConsumer``): polls the queue, groups a batch by tenant (a tenant's messages share a partition, so they arrive in order), and for each tenant runs ONE
transaction under the tenant's ingest turn: ``process_raw(defer_scoring=True)`` for every still-queued row, then ``finalize_alerts`` + ``refresh_incidents`` once, exactly like a
synchronous batch. At-least-once delivery is harmless because only rows still ``queued`` are processed. A group that fails is retried event by event, so one poison event cannot
block its neighbours; an event that keeps failing (``intake_max_attempts``) is dead-lettered with a sanitized reason and its raw row marked ``failed``. SLO: receive -> alert
visible p95 < 10 s.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import random
import threading
import time
from collections import defaultdict
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeout

from triagepilot.ingestion import (
    EnvelopeError,
    IntakeMessage,
    QueueFull,
    QueueUnavailable,
    Rejection,
    serialize_event,
    sha256_hex,
    validate_batch,
)
from triagepilot.normalization import supported_sources
from triagepilot.telemetry import new_id, new_ids, utcnow
from triagepilot_api.core import latency as perf
from triagepilot_api.core import metrics
from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.runtime_services import blobs, enrichment, queue
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import DeadLetterRow, RawEventRow
from triagepilot_api.detection import incident_refresh
from triagepilot_api.intake.ingest_service import TenantBusy, take_tenant_turn
from triagepilot_api.intake.pipeline import (
    IdFactory,
    finalize_alerts,
    finish_batch,
    preload_batch,
    prepare_raw,
    process_raw,
)
from triagepilot_api.trust import audit

log = logging.getLogger("triagepilot.intake")

INTERNAL_SOURCES = {"decoy"}
QUEUED = "queued"
DURABLE_BACKENDS = ("kafka", "redis")


def resolve_mode(s: Settings | None = None) -> str:
    """``sync`` | ``async``. ``auto``: async in prod when the queue is durable (kafka/redis), sync everywhere else (laptop, tests); an explicit ``async`` in prod with a
    non-durable queue is refused at boot (prod_config) because "accepted" would not survive a restart."""
    s = s or get_settings()
    if s.ingest_mode in ("sync", "async"):
        return s.ingest_mode
    return "async" if s.env == "prod" and s.queue_backend in DURABLE_BACKENDS else "sync"


# ------------------------------------------------------------------ request side


def queue_depth() -> int | None:
    """The backlog without a broker round trip: a queue that keeps a background probe (Kafka) answers from its cache (None = not known yet / stale); the in-process and
    Redis queues are cheap to ask directly. Used by the request path, ``/metrics`` and the sweeper; ``queue().depth()`` stays the exact, blocking read."""
    q = queue()
    cached = getattr(q, "depth_cached", None)
    try:
        return cached() if cached is not None else q.depth()
    except Exception:  # noqa: BLE001
        return None


def check_capacity() -> None:
    """Backpressure BEFORE anything is stored: a queue that is far behind answers 503 + Retry-After instead of growing without bound. Reads the cached depth: the accept
    path makes no broker round trip for it (an unknown depth is not a reason to refuse; the publish decides)."""
    s = get_settings()
    depth = queue_depth()
    if depth is None:
        return
    if s.intake_max_backlog and depth >= s.intake_max_backlog:
        err = ApiError("SERVICE_BUSY", "intake is behind; retry shortly")
        err.headers["Retry-After"] = "5"
        raise err


def prepare_events(events: Any) -> tuple[list[tuple[int, bytes, str]], list[dict[str, Any]], str]:  # noqa: ANN401
    """Serialize and hash every event ONCE. Returns ``(prepared, rejected, request_digest)``; the request digest (over the digests, so it identifies the content) is what the
    idempotency key is checked against: no second canonical-JSON pass over the whole body."""
    prepared: list[tuple[int, bytes, str]] = []
    rejected: list[dict[str, Any]] = []
    h = hashlib.sha256()
    for index, event in enumerate(events):
        data, rej = serialize_event(index, event)
        if rej is not None or data is None:
            rejected.append((rej or Rejection(index, "INVALID", "invalid event")).as_dict())
            h.update(b"!" + str(index).encode() + b";")
            continue
        digest = sha256_hex(data)
        prepared.append((index, data, digest))
        h.update(digest.encode())
    return prepared, rejected, h.hexdigest()


def accept_batch(db: Any, *, tenant_id: str, actor: str, source: str, events: Any, ingest_key: str | None, correlation_id: str,  # noqa: ANN401
                 source_ip: str | None, ids: IdFactory | None = None, prepared_events: tuple[list[tuple[int, bytes, str]], list[dict[str, Any]], str] | None = None
                 ) -> tuple[dict[str, Any], list[IntakeMessage]]:
    """Validate, de-duplicate, preserve and mark ``queued``. Returns the response body and the messages to publish AFTER the caller's transaction commits."""
    ids = ids or IdFactory()
    external = [x for x in supported_sources() if x not in INTERNAL_SOURCES]
    if source not in external:
        raise ApiError("VALIDATION_ERROR", f"unsupported source '{source}'", [{"supported": external}])
    try:
        validate_batch(events)
    except EnvelopeError as exc:
        raise ApiError("VALIDATION_ERROR", exc.message) from exc
    store = blobs()
    prepared, rejected, _ = prepared_events if prepared_events is not None else prepare_events(events)
    known: set[str] = set()
    digests = [d for _, _, d in prepared]
    for i in range(0, len(digests), 500):  # one query per 500 events instead of one per event
        known.update(db.execute(select(RawEventRow.payload_hash).where(
            RawEventRow.tenant_id == tenant_id, RawEventRow.source == source, RawEventRow.payload_hash.in_(digests[i:i + 500]),
            RawEventRow.mapping_status.in_(["mapped", "partial", "duplicate", QUEUED]))).scalars())
    duplicates = 0
    messages: list[IntakeMessage] = []
    now = utcnow()
    fresh: list[tuple[bytes, str]] = []
    for _index, data, digest in prepared:
        if digest in known:  # an identical payload is already preserved (or already waiting in the queue): replay, not a new alert occurrence
            duplicates += 1
            continue
        known.add(digest)  # the same payload twice in ONE request counts once
        fresh.append((data, digest))
    refs = store_payloads(store, tenant_id, [d for d, _ in fresh])  # the raw payloads are preserved BEFORE the rows that point at them are written
    raw_ids = new_ids("raw", len(fresh)) if type(ids) is IdFactory else [ids.new("raw", tenant_id) for _ in fresh]  # in order: the consumer reads a request back by id
    for (data, digest), ref, raw_id in zip(fresh, refs, raw_ids, strict=True):
        raw = RawEventRow(id=raw_id, tenant_id=tenant_id, source=source, received_at=now, payload_ref=ref, payload_hash=digest, size_bytes=len(data),
                          mapping_status=QUEUED, parse_issues=[], retention_class="raw_30d", ingest_key=ingest_key, correlation_id=correlation_id)
        db.add(raw)
        messages.append(IntakeMessage(id=new_id("msg"), tenant_id=tenant_id, source=source, raw_event_id=raw.id, correlation_id=correlation_id, extra={"actor": actor}))
    db.flush()
    audit.record(db, tenant_id=tenant_id, actor=actor, action="ingest.batch", resource=f"source:{source}", correlation_id=correlation_id, source_ip=source_ip,
                 details={"accepted": len(messages), "duplicates": duplicates, "rejected": len(rejected), "queued": True, "idempotency_key": ingest_key})
    return {"accepted": len(messages), "duplicates": duplicates, "rejected": rejected, "queued": True}, messages


_blob_pool: ThreadPoolExecutor | None = None
_blob_pool_lock = threading.Lock()


def store_payloads(store: Any, tenant_id: str, payloads: list[bytes]) -> list[str]:  # noqa: ANN401
    """Write the request's raw payloads: one file each, written concurrently (file I/O releases the GIL; a request is up to hundreds of small files), order kept."""
    global _blob_pool
    if len(payloads) < 4:
        return [store.put(tenant_id, d)[0] for d in payloads]
    if _blob_pool is None:
        with _blob_pool_lock:
            if _blob_pool is None:
                _blob_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="blob-put")
    return list(_blob_pool.map(lambda d: store.put(tenant_id, d)[0], payloads))


def publish(messages: list[IntakeMessage]) -> int:
    """After the commit. A failure is never raised to the client (the rows are durable and ``queued``; the sweeper republishes); it is counted and logged."""
    q = queue()
    many = getattr(q, "publish_many", None)
    if many is not None:  # one flush for the whole request (Kafka): not one acknowledged round trip per event
        try:
            return many(messages)
        except (QueueFull, QueueUnavailable) as e:
            metrics.INTAKE.labels("publish_failed").inc()
            log.warning("intake publish deferred to the sweeper: %s", type(e).__name__)
            return 0
        except Exception as e:  # noqa: BLE001
            metrics.INTAKE.labels("publish_failed").inc()
            log.warning("intake publish failed: %s", type(e).__name__)
            return 0
    sent = 0
    for m in messages:
        try:
            q.publish(m)
            sent += 1
        except (QueueFull, QueueUnavailable) as e:
            metrics.INTAKE.labels("publish_failed").inc()
            log.warning("intake publish deferred to the sweeper: %s", type(e).__name__)
            break  # the rest would fail the same way; the sweeper picks all of them up
        except Exception as e:  # noqa: BLE001
            metrics.INTAKE.labels("publish_failed").inc()
            log.warning("intake publish failed: %s", type(e).__name__)
            break
    return sent


_republished: dict[str, float] = {}  # raw event id -> monotonic time this process last put it back on the queue (the cooldown)
_republished_lock = threading.Lock()


def sweep(now: Any = None, *, limit: int = 1000, tenant_ids: list[str] | None = None, leader: bool = True) -> int:  # noqa: ANN401
    """Re-publish rows that were accepted but never reached (or never left) the queue: a publish that failed after the commit, a queue that lost its data, a consumer that died
    with messages in flight. Idempotent: consumers skip rows that are no longer ``queued``.

    It is a RECOVERY path, so it must never add load of its own (it once did: every cycle re-published every row still waiting its turn behind a deep queue, and the queue
    depth grew by thousands per minute while the acked POSTs were a handful). Hence:

    * only the sweep leader runs it (lease ``intake-sweeper``): N workers do not each re-publish the same rows;
    * only while the queue is nearly empty (``intake_sweep_idle_depth``): a deep queue means rows are waiting, not lost;
    * only rows older than ``intake_sweep_age_s``, at most ``intake_sweep_per_cycle`` per call (all tenants together), and a row it re-published is left alone for
      ``intake_sweep_cooldown_s``."""
    from triagepilot_api.db.base import system_session
    from triagepilot_api.db.models import TenantRow
    from triagepilot_api.trust import leases

    s = get_settings()
    if leader and not leases.try_acquire("intake-sweeper", ttl_s=max(60.0, s.intake_sweep_age_s / 2)):
        return 0
    depth = queue_depth()
    if depth is None or depth > s.intake_sweep_idle_depth:  # (an unknown depth: a broker that cannot report it cannot take a re-publish either; try next cycle)
        return 0
    now = now or utcnow()
    cutoff = now - timedelta(seconds=s.intake_sweep_age_s)
    mono = time.monotonic()
    with _republished_lock:
        for rid in [r for r, t in _republished.items() if mono - t > s.intake_sweep_cooldown_s]:
            del _republished[rid]
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in tenant_ids]
    budget = min(limit, s.intake_sweep_per_cycle) if tenant_ids is None else limit
    sent = 0
    for tid in tenants:
        if budget <= 0:
            break
        with tenant_session(tid, read_only=True) as db:
            rows = list(db.execute(select(RawEventRow.id, RawEventRow.source, RawEventRow.correlation_id).where(
                RawEventRow.tenant_id == tid, RawEventRow.mapping_status == QUEUED, RawEventRow.received_at < cutoff).order_by(RawEventRow.received_at)
                .limit(budget + len(_republished))))
        with _republished_lock:
            rows = [r for r in rows if r[0] not in _republished][:budget]
        if rows:
            msgs = [IntakeMessage(id=new_id("msg"), tenant_id=tid, source=src, raw_event_id=rid, correlation_id=corr or "", extra={"actor": "system:intake-recovery"})
                    for rid, src, corr in rows]
            n = publish(msgs)
            with _republished_lock:
                _republished.update({m.raw_event_id: mono for m in msgs})
            budget -= len(msgs)
            sent += n
            metrics.INTAKE.labels("recovered").inc(len(msgs))
    return sent


# ------------------------------------------------------------------ consumer side


# lock_not_available, deadlock, serialization failure, query_canceled, too_many_connections, admin_shutdown, connection failures
TRANSIENT_SQLSTATES = {"55P03", "40P01", "40001", "57014", "53300", "57P01", "08000", "08003", "08006"}

_tenant_locks: dict[str, threading.Lock] = {}
_tenant_locks_guard = threading.Lock()


@contextlib.contextmanager
def tenant_mutex(tenant_id: str, wait_s: float) -> Iterator[None]:
    """One writer per tenant INSIDE this process, taken before a database connection is: consumer threads of one process that hold messages of the same tenant queue here
    (holding nothing) instead of each holding a pooled connection while waiting on the database's advisory lock. Across processes the advisory lock does the same job."""
    with _tenant_locks_guard:
        lock = _tenant_locks.setdefault(tenant_id, threading.Lock())
    end = time.monotonic() + max(0.0, wait_s)
    while not lock.acquire(timeout=max(0.0, min(1.0, end - time.monotonic()))):
        beat()  # waiting for the tenant's turn is alive, not stuck
        if time.monotonic() >= end:
            raise TenantBusy(tenant_id)
    try:
        yield
    finally:
        lock.release()


_last = threading.local()  # .held: how long this thread's last write turn was held (drives the adaptive chunk size)


@contextlib.contextmanager
def write_turn(tenant_id: str, wait_s: float, *, ingest: bool = True) -> Iterator[Any]:
    """The consumer's write transaction for one tenant: this process's turn, then the database's, then a tenant session. ``tp_intake_write_seconds`` is how long the turn is
    HELD (first statement to commit): the time other writers of the tenant (the API's row updates included) can be made to wait. ``ingest=False`` (a drain turn of the debounced
    incident refresh, which has its own ``tp_incident_refresh_seconds``) leaves that histogram and the adaptive chunk size alone."""
    kind = "ingest" if ingest else "drain"
    entered = time.monotonic()
    with tenant_mutex(tenant_id, wait_s), tenant_session(tenant_id) as db:
        take_tenant_turn(db, tenant_id, wait_s=wait_s, on_wait=beat)
        held, cpu0, timing = time.monotonic(), time.thread_time(), perf.start_request()  # (the engine's timing hook accumulates this thread's database time into ``timing``)
        yield db
        worked = time.monotonic()
    done = time.monotonic()
    # what a turn costs, split so a slow stack can be told from slow code: waiting for the turn, this thread's CPU, time in the database driver, and the COMMIT (which includes the
    # before-commit audit insert and, with TP_AUDIT_CHAIN_MODE=inline, the chain lock wait)
    metrics.INTAKE_TURN_WAIT.labels(kind).observe(held - entered)
    metrics.INTAKE_TURN_CPU.labels(kind).observe(max(0.0, time.thread_time() - cpu0))
    metrics.INTAKE_TURN_DB.labels(kind).observe(timing["db_ms"] / 1000)
    metrics.INTAKE_TURN_COMMIT.labels(kind).observe(done - worked)
    incident_refresh.commit_carry(db.info)  # (only a COMMITTED turn gets here: what the size guard carries to the next turn)
    if ingest:
        _last.held = done - held
        metrics.INTAKE_WRITE.observe(_last.held)


class IntakeConsumer:
    def __init__(self, q: Any = None, *, batch: int | None = None, wait_s: float | None = None, max_attempts: int | None = None) -> None:  # noqa: ANN401
        s = get_settings()
        self.q = q if q is not None else queue()
        self.batch = batch or s.intake_batch
        self.wait_s = wait_s if wait_s is not None else s.intake_batch_wait_ms / 1000
        self.max_attempts = max_attempts or s.intake_max_attempts
        self.lock_wait_s, self.retry_attempts, self.poll_budget_s = s.intake_lock_wait_s, s.intake_retry_attempts, s.intake_poll_budget_s
        self.chunk_max, self.chunk_min, self.target_s = max(1, s.intake_write_chunk), max(1, s.intake_write_chunk_min), s.intake_write_target_s
        self.chunk = self.chunk_max  # adaptive: shrinks while write turns run long, grows back while they are quick
        self._recent: set[str] = set()  # tenants this consumer wrote and whose incident marks it still has to drain (deferred refresh)

    # -- one pass
    def _take(self, n: int, timeout: float) -> list[IntakeMessage]:
        many = getattr(self.q, "poll_many", None)  # Kafka: one round trip for the batch
        if many is not None:
            return many(n, timeout)
        first = self.q.poll(timeout=timeout)
        out = [first] if first is not None else []
        while out and len(out) < n:
            m = self.q.poll(timeout=0.0)
            if m is None:
                break
            out.append(m)
        return out

    def run_once(self, timeout: float = 1.0) -> int:
        """Take up to ``batch`` messages (waiting at most ``timeout`` for the first, then up to ``wait_s`` for stragglers so a batch can fill: per-batch work is amortised
        over its events), process them per tenant. Returns messages handled.

        Poll-to-commit is bounded: the whole pass (every tenant's waits, retries and writes) must end within ``intake_poll_budget_s``; a tenant group the budget has no room
        for is handed back to the queue untouched, so the consumer polls again (and stays in its Kafka group) in time."""
        msgs = self._take(self.batch, timeout)
        if not msgs:
            self._tick(())
            return 0
        deadline = time.monotonic() + self.poll_budget_s
        end = time.monotonic() + self.wait_s
        while len(msgs) < self.batch and time.monotonic() < end:
            more = self._take(self.batch - len(msgs), min(0.05, max(0.0, end - time.monotonic())))
            if not more:
                time.sleep(0.01)
                continue
            msgs.extend(more)
        by_tenant: dict[str, list[IntakeMessage]] = defaultdict(list)
        for m in msgs:
            by_tenant[m.tenant_id].append(m)
        for tid, group in by_tenant.items():
            if time.monotonic() >= deadline:
                self._hand_back(group)
                continue
            self._process(tid, group, deadline)
        self._tick(by_tenant)
        return len(msgs)

    def _tick(self, busy: Any) -> None:  # noqa: ANN401
        """Drain the incident marks of the tenants this consumer wrote that were NOT just handled in this pass (a consumer busy with one tenant must not starve another's lag cap)."""
        for tid in [t for t in self._recent if t not in busy]:
            try:
                if incident_refresh.tick(tid):
                    continue
            except Exception:  # noqa: BLE001
                log.warning("incident refresh tick for %s failed", tid, exc_info=True)
                continue
            self._recent.discard(tid)

    def drain(self, max_rounds: int = 1000) -> int:
        """Process until the queue is empty (tests, shutdown, the sync-compat helper)."""
        total = 0
        for _ in range(max_rounds):
            n = self.run_once(timeout=0.0)
            if n == 0:
                break
            total += n
        return total

    # -- per tenant
    @staticmethod
    def transient(exc: BaseException) -> bool:
        """A failure that says nothing about the events: a lock wait that timed out, a deadlock / serialization failure, a dropped connection, an exhausted pool, a tenant
        turn that stayed taken. Retrying the same batch later is right; judging its events one by one is wrong (each would meet the same lock)."""
        if isinstance(exc, (TenantBusy, PoolTimeout, OperationalError, InterfaceError)):
            return True
        if isinstance(exc, DBAPIError):
            code = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
            return exc.connection_invalidated or code in TRANSIENT_SQLSTATES
        return False

    def _attempt(self, tenant_id: str, msgs: list[IntakeMessage], deadline: float) -> bool:
        """The WHOLE batch in one transaction, retried with exponential backoff (and jitter) while the failure is transient. True = done; False = still transient after
        ``intake_retry_attempts`` or out of poll budget (the caller hands the batch back); anything else (a poison event) is raised."""
        delay = 0.25
        for n in range(self.retry_attempts):
            beat()
            try:
                metrics.INTAKE.labels("processed").inc(self._transaction(tenant_id, msgs, min(float(self.lock_wait_s), max(1.0, deadline - time.monotonic()))))
                return True
            except Exception as e:  # noqa: BLE001
                if not self.transient(e):
                    raise
                metrics.INTAKE.labels("lock_retry").inc()
                log.warning("intake batch of %s for %s hit a transient database condition (%s): attempt %s/%s", len(msgs), tenant_id, type(e).__name__, n + 1, self.retry_attempts)
                pause = delay * (0.5 + random.random())  # noqa: S311 - jitter, not security
                if n + 1 >= self.retry_attempts or time.monotonic() + pause >= deadline:
                    return False
                end = time.monotonic() + pause
                while time.monotonic() < end:  # (in slices, so the heartbeat keeps going through a long backoff)
                    time.sleep(min(1.0, max(0.0, end - time.monotonic())))
                    beat()
                delay = min(delay * 2, 5.0)
        return False

    def _adapt(self) -> None:
        """Chunk size follows the write turn's lock hold, with two guards against the r7 spiral. Part of a turn is FIXED per chunk (the candidate pool read, the open-incident
        scan, the component walk: ~0.14 s at 100 events and 0.46 s at 10, growing with state), so a smaller chunk does not make a turn proportionally shorter, it makes every event
        dearer (CPU per event x20 in r7). Hence: the floor is ``intake_write_chunk_min`` (50), a long turn shrinks the chunk by a quarter (not a half), and a turn under the
        target grows it back at once (it used to need a quarter of the target, so the shrink was one-way)."""
        held = getattr(_last, "held", None)
        if held is None:
            return
        if held > self.target_s:
            self.chunk = max(self.chunk_min, self.chunk * 3 // 4)
        elif held < self.target_s:
            self.chunk = min(self.chunk_max, int(self.chunk * 1.5) + 1)
        metrics.INTAKE_CHUNK.set(self.chunk)

    def _process(self, tenant_id: str, msgs: list[IntakeMessage], deadline: float | None = None) -> None:
        """A tenant's messages are written in CHUNKS, one transaction each. A write turn holds the tenant's alert row locks until it commits, and an API writer (an analyst
        changing an alert's status) waits for them at most ``db_lock_timeout_ms`` before it gets a 503: so a turn must stay short whatever the batch size. The chunk size
        adapts to how long turns actually take (``intake_write_target_s``); the rest of a pass that runs out of poll budget or meets a lock that will not free is handed back."""
        deadline = deadline if deadline is not None else time.monotonic() + self.poll_budget_s
        remaining = list(msgs)
        while remaining:
            if time.monotonic() >= deadline:
                self._hand_back(remaining)
                return
            beat()  # one per write chunk: a long batch is alive
            self._drain(tenant_id, backpressure=True)  # (a mark past the lag cap is drained BEFORE this chunk: intake slows, incidents do not go stale)
            part = remaining[:self.chunk]
            _last.held = None
            wall = time.monotonic()
            try:
                if not self._attempt(tenant_id, part, deadline):
                    self._hand_back(remaining)
                    return
            except Exception as e:  # noqa: BLE001
                metrics.INTAKE.labels("isolated").inc()
                log.warning("intake batch failed (%s): isolating the poison event one by one", type(e).__name__)
                for m in part:  # not transient: one bad event. Each message in its own transaction (a transient failure there is again retried, never counted against the event)
                    try:
                        if not self._attempt(tenant_id, [m], deadline):
                            self._hand_back([m])
                    except Exception as e2:  # noqa: BLE001
                        self._failed(tenant_id, m, e2)
            else:
                self._adapt()
                incident_refresh.note_chunk(tenant_id, time.monotonic() - wall)  # (what the next look at this tenant will have to wait for)
                self._recent.add(tenant_id)
                self._drain(tenant_id)
            remaining = remaining[len(part):]

    def _drain(self, tenant_id: str, *, backpressure: bool = False) -> None:
        """The debounced incident refresh's hook: never lets a failed drain fail or lose ingest (the marks are durable, the next tick or the sweeper retries)."""
        try:
            if backpressure:
                incident_refresh.before_chunk(tenant_id)
            else:
                incident_refresh.maybe_drain(tenant_id)
        except Exception:  # noqa: BLE001
            log.warning("incident drain for %s failed", tenant_id, exc_info=True)

    def _hand_back(self, msgs: list[IntakeMessage]) -> None:
        """Put messages back on the queue untouched (no attempt is counted: nothing is wrong with them). If even that fails the rows are still ``queued``: the sweeper has them."""
        metrics.INTAKE.labels("requeued").inc(len(msgs))
        for m in msgs:
            try:
                self.q.publish(m)
            except Exception:  # noqa: BLE001
                log.warning("intake hand-back publish failed", exc_info=True)
                break

    def _transaction(self, tenant_id: str, msgs: list[IntakeMessage], lock_wait_s: float = 30.0) -> int:
        """Three phases, so the tenant lock and a database connection are held only while the database is actually being written:

        1. read the queued rows (short read-only transaction), then read the payloads and normalize them (pure Python: no connection held);
        2. ONE write transaction under the tenant's ingest turn: batch-read what the events need (dedup keys, alerts, assets), attach every event, ONE flush (multi-row
           INSERTs), then score / correlate once per alert;
        3. commit (the lock goes with it)."""
        store, enrich, ids = blobs(), enrichment(), IdFactory()
        actors = {m.raw_event_id: str(m.extra.get("actor") or "system:intake") for m in msgs}
        with tenant_session(tenant_id, read_only=True) as db:
            queued_ids = list(db.execute(select(RawEventRow.id).where(RawEventRow.tenant_id == tenant_id, RawEventRow.id.in_(list(actors)), RawEventRow.mapping_status == QUEUED)
                                         .order_by(RawEventRow.received_at, RawEventRow.id)).scalars())
            rows = list(db.execute(select(RawEventRow).where(RawEventRow.tenant_id == tenant_id, RawEventRow.id.in_(queued_ids))).scalars()) if queued_ids else []
            snapshot = {r.id: (r.payload_ref, r.source, r.tenant_id) for r in rows}
        if not queued_ids:
            metrics.INTAKE.labels("skipped").inc(len(msgs))  # a redelivery (or a sweeper re-publish) of rows that are already done: no work, not "processed"
            return 0
        def read(rid: str) -> bytes | None:  # blob reads are I/O (a volume, possibly a network one): done concurrently, they release the GIL
            try:
                return store.get(snapshot[rid][0])
            except (KeyError, ValueError, OSError):
                return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            blobs_by_id = dict(zip(queued_ids, pool.map(read, queued_ids), strict=True))
        prepared: dict[str, tuple[Any, Any] | None] = {}
        for rid in queued_ids:
            _ref, source, tid = snapshot[rid]
            stub = RawEventRow(id=rid, tenant_id=tid, source=source, payload_ref=snapshot[rid][0])  # transient: only prepare_raw reads it
            data = blobs_by_id[rid]
            prepared[rid] = prepare_raw(store, ids, stub, data) if data is not None else None
        with write_turn(tenant_id, lock_wait_s) as db:
            raws = list(db.execute(select(RawEventRow).where(RawEventRow.tenant_id == tenant_id, RawEventRow.id.in_(queued_ids), RawEventRow.mapping_status == QUEUED)
                                   .order_by(RawEventRow.received_at, RawEventRow.id)).scalars())
            if not raws:
                metrics.INTAKE.labels("skipped").inc(len(msgs))
                return 0
            ctx = preload_batch(db, tenant_id, [prepared[r.id] for r in raws if prepared.get(r.id) is not None])
            accepted = duplicates = rejected = new_alerts = 0
            touched: set[str] = set()
            created: dict[str, dict[str, Any]] = {}
            arrived: dict[str, list[Any]] = {}
            by_actor: dict[str, int] = defaultdict(int)
            correlation = raws[0].correlation_id or ""
            for raw in raws:
                actor = actors[raw.id]
                out = process_raw(db, store, enrich, ids, raw, actor=actor, correlation_id=raw.correlation_id or "", defer_scoring=True, prepared=prepared.get(raw.id), batch=ctx)
                if out.status == "accepted":
                    accepted += 1
                    new_alerts += int(out.created_alert)
                    touched |= out.touched
                    if out.created_alert and out.alert_id and out.created_info:
                        created[out.alert_id] = out.created_info
                    if out.alert_id and out.event is not None:
                        arrived.setdefault(out.alert_id, []).append(out.event)
                    new_alerts += out.merge_derived(created, arrived)
                elif out.status == "duplicate":
                    duplicates += 1
                else:
                    rejected += 1
                by_actor[actor] += 1
            finish_batch(db, ctx)  # search_text once per alert, ONE flush for every row of the batch
            actor = max(by_actor, key=lambda a: by_actor[a])
            finalize_alerts(db, enrich, tenant_id, created, touched, actor=actor, correlation_id=correlation, new_events=arrived)
            incident_refresh.after_turn(db, tenant_id, touched, correlation_id=correlation, arrived=arrived)  # inline: the refresh itself; deferred: immediate-priority components now, the rest marked
            audit.record(db, tenant_id=tenant_id, actor=actor, action="ingest.processed", resource=f"source:{raws[0].source}", correlation_id=correlation,
                         details={"accepted": accepted, "duplicates": duplicates, "rejected": rejected, "new_alerts": new_alerts, "batch": len(raws)})
        return len(msgs)

    def _failed(self, tenant_id: str, m: IntakeMessage, exc: Exception) -> None:
        m.attempts += 1
        category = type(exc).__name__[:40]
        if m.attempts < self.max_attempts:
            metrics.INTAKE.labels("retried").inc()
            try:
                self.q.publish(m)
            except Exception:  # noqa: BLE001 - the row is still queued: the sweeper will pick it up
                log.warning("intake retry publish failed", exc_info=True)
            return
        metrics.INTAKE.labels("dead").inc()
        log.error("intake event dead-lettered after %s attempts (%s)", m.attempts, category)
        try:
            self.q.dead_letter(m, f"processing_failed:{category}")
        except Exception:  # noqa: BLE001
            log.warning("dead-letter publish failed", exc_info=True)
        with tenant_session(tenant_id) as db:  # the raw row ends failed (never stays queued for the sweeper to loop on), with a dead-letter record the console shows
            raw = db.get(RawEventRow, m.raw_event_id)
            if raw is not None and raw.mapping_status == QUEUED:
                raw.mapping_status = "failed"
                db.add(DeadLetterRow(id=new_id("dlq"), tenant_id=tenant_id, source=raw.source, raw_event_id=raw.id, reason_code="PROCESSING_FAILED",
                                     detail=f"intake gave up after {m.attempts} attempts ({category})", created_at=utcnow()))


# ------------------------------------------------------------------ running consumers


_last_beat: float | None = None


_last_file_beat = 0.0


def beat() -> None:
    """Proof of life: a process-local timestamp (the metric) and, for a stand-alone worker, a heartbeat file (the container health check). Called by every consumer loop pass,
    by every write chunk and retry of a long batch, and while waiting for a tenant's turn: so a consumer that is busy is never mistaken for a stuck one, and one that really
    hangs inside a single statement or a single chunk (nothing calls this) is still caught."""
    global _last_beat, _last_file_beat
    _last_beat = now = time.monotonic()
    if now - _last_file_beat < 1.0:  # the file is rewritten at most once a second
        return
    _last_file_beat = now
    path = os.environ.get("TP_INTAKE_HEARTBEAT_FILE")
    if path:
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(str(int(time.time())))
        except OSError:
            pass


def heartbeat_age_s() -> float | None:
    return None if _last_beat is None else time.monotonic() - _last_beat


def consumer_loop(stop: threading.Event, name: str = "intake") -> None:
    c = IntakeConsumer()
    while not stop.is_set():
        beat()
        try:
            c.run_once(timeout=1.0)
        except Exception:  # noqa: BLE001 - a broker blip must not kill the consumer
            log.error("intake consumer error", exc_info=True)
            stop.wait(2.0)


def start_consumers(stop: threading.Event, n: int) -> list[threading.Thread]:
    threads = [threading.Thread(target=consumer_loop, args=(stop, f"intake-{i}"), name=f"intake-consumer-{i}", daemon=True) for i in range(max(0, n))]
    for t in threads:
        t.start()
    return threads
