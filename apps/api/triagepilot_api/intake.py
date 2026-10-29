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

import hashlib
import logging
import os
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from tp_ingestion import (
    EnvelopeError,
    IntakeMessage,
    QueueFull,
    QueueUnavailable,
    Rejection,
    serialize_event,
    sha256_hex,
    validate_batch,
)
from tp_normalization import supported_sources
from tp_telemetry import new_id, utcnow

from . import audit, metrics
from .config import Settings, get_settings
from .db.base import tenant_session
from .db.models import DeadLetterRow, RawEventRow
from .errors import ApiError
from .incidents import refresh_incidents
from .pipeline import IdFactory, finalize_alerts, finish_batch, preload_batch, prepare_raw, process_raw
from .services import blobs, enrichment, queue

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


def check_capacity() -> None:
    """Backpressure BEFORE anything is stored: a queue that is far behind answers 503 + Retry-After instead of growing without bound."""
    s = get_settings()
    try:
        depth = queue().depth()
    except Exception:  # noqa: BLE001 - an unreadable depth is not a reason to refuse (the publish decides)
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
    for _index, data, digest in prepared:
        if digest in known:  # an identical payload is already preserved (or already waiting in the queue): replay, not a new alert occurrence
            duplicates += 1
            continue
        known.add(digest)  # the same payload twice in ONE request counts once
        ref, _ = store.put(tenant_id, data)
        raw = RawEventRow(id=ids.new("raw", tenant_id), tenant_id=tenant_id, source=source, received_at=now, payload_ref=ref, payload_hash=digest, size_bytes=len(data),
                          mapping_status=QUEUED, parse_issues=[], retention_class="raw_30d", ingest_key=ingest_key, correlation_id=correlation_id)
        db.add(raw)
        messages.append(IntakeMessage(id=new_id("msg"), tenant_id=tenant_id, source=source, raw_event_id=raw.id, correlation_id=correlation_id, extra={"actor": actor}))
    db.flush()
    audit.record(db, tenant_id=tenant_id, actor=actor, action="ingest.batch", resource=f"source:{source}", correlation_id=correlation_id, source_ip=source_ip,
                 details={"accepted": len(messages), "duplicates": duplicates, "rejected": len(rejected), "queued": True, "idempotency_key": ingest_key})
    return {"accepted": len(messages), "duplicates": duplicates, "rejected": rejected, "queued": True}, messages


def publish(messages: list[IntakeMessage]) -> int:
    """After the commit. A failure is never raised to the client (the rows are durable and ``queued``; the sweeper republishes); it is counted and logged."""
    q = queue()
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


def sweep(now: Any = None, *, limit: int = 1000, tenant_ids: list[str] | None = None) -> int:  # noqa: ANN401
    """Re-publish rows that were accepted but never reached (or never left) the queue: published-after-commit failures, a queue that lost its data, a consumer that died
    with messages in flight. Idempotent: consumers skip rows that are no longer ``queued``. Called from the background loop (leader only)."""
    from .db.base import system_session
    from .db.models import TenantRow

    now = now or utcnow()
    s = get_settings()
    cutoff = now - timedelta(seconds=s.intake_sweep_age_s)
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in tenant_ids]
    sent = 0
    for tid in tenants:
        with tenant_session(tid, read_only=True) as db:
            rows = list(db.execute(select(RawEventRow.id, RawEventRow.source, RawEventRow.correlation_id).where(
                RawEventRow.tenant_id == tid, RawEventRow.mapping_status == QUEUED, RawEventRow.received_at < cutoff).order_by(RawEventRow.received_at).limit(limit)))
        if rows:
            msgs = [IntakeMessage(id=new_id("msg"), tenant_id=tid, source=src, raw_event_id=rid, correlation_id=corr or "", extra={"actor": "system:intake-recovery"})
                    for rid, src, corr in rows]
            sent += publish(msgs)
            metrics.INTAKE.labels("recovered").inc(len(msgs))
    return sent


# ------------------------------------------------------------------ consumer side


class IntakeConsumer:
    def __init__(self, q: Any = None, *, batch: int | None = None, wait_s: float | None = None, max_attempts: int | None = None) -> None:  # noqa: ANN401
        s = get_settings()
        self.q = q if q is not None else queue()
        self.batch = batch or s.intake_batch
        self.wait_s = wait_s if wait_s is not None else s.intake_batch_wait_ms / 1000
        self.max_attempts = max_attempts or s.intake_max_attempts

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
        over its events), process them per tenant. Returns messages handled."""
        msgs = self._take(self.batch, timeout)
        if not msgs:
            return 0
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
            self._process(tid, group)
        return len(msgs)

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
    def _process(self, tenant_id: str, msgs: list[IntakeMessage]) -> None:
        try:
            done = self._transaction(tenant_id, msgs)
            metrics.INTAKE.labels("processed").inc(done)
            return
        except Exception as e:  # noqa: BLE001
            log.warning("intake batch failed (%s): retrying event by event", type(e).__name__)
        for m in msgs:  # isolate a poison event: each message in its own transaction
            try:
                metrics.INTAKE.labels("processed").inc(self._transaction(tenant_id, [m]))
            except Exception as e:  # noqa: BLE001
                self._failed(tenant_id, m, e)

    def _transaction(self, tenant_id: str, msgs: list[IntakeMessage]) -> int:
        """Three phases, so the tenant lock and a database connection are held only while the database is actually being written:

        1. read the queued rows (short read-only transaction), then read the payloads and normalize them (pure Python: no connection held);
        2. ONE write transaction under the tenant's ingest turn: batch-read what the events need (dedup keys, alerts, assets), attach every event, ONE flush (multi-row
           INSERTs), then score / correlate once per alert;
        3. commit (the lock goes with it)."""
        from .ingest_service import take_tenant_turn

        store, enrich, ids = blobs(), enrichment(), IdFactory()
        actors = {m.raw_event_id: str(m.extra.get("actor") or "system:intake") for m in msgs}
        with tenant_session(tenant_id, read_only=True) as db:
            queued_ids = list(db.execute(select(RawEventRow.id).where(RawEventRow.tenant_id == tenant_id, RawEventRow.id.in_(list(actors)), RawEventRow.mapping_status == QUEUED)
                                         .order_by(RawEventRow.received_at, RawEventRow.id)).scalars())
            rows = list(db.execute(select(RawEventRow).where(RawEventRow.tenant_id == tenant_id, RawEventRow.id.in_(queued_ids))).scalars()) if queued_ids else []
            snapshot = {r.id: (r.payload_ref, r.source, r.tenant_id) for r in rows}
        if not queued_ids:
            return len(msgs)  # redelivery of something already done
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
        with tenant_session(tenant_id) as db:
            take_tenant_turn(db, tenant_id)
            raws = list(db.execute(select(RawEventRow).where(RawEventRow.tenant_id == tenant_id, RawEventRow.id.in_(queued_ids), RawEventRow.mapping_status == QUEUED)
                                   .order_by(RawEventRow.received_at, RawEventRow.id)).scalars())
            if not raws:
                return len(msgs)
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
                elif out.status == "duplicate":
                    duplicates += 1
                else:
                    rejected += 1
                by_actor[actor] += 1
            finish_batch(db, ctx)  # search_text once per alert, ONE flush for every row of the batch
            actor = max(by_actor, key=lambda a: by_actor[a])
            finalize_alerts(db, enrich, tenant_id, created, touched, actor=actor, correlation_id=correlation, new_events=arrived)
            refresh_incidents(db, tenant_id, touched, correlation_id=correlation, batch_events=arrived)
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


def beat() -> None:
    """Called by every consumer loop pass: a process-local timestamp (the metric) and, for a stand-alone worker, a heartbeat file (the container health check)."""
    global _last_beat
    _last_beat = time.monotonic()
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
