"""KafkaQueue: the IntakeQueue on a Kafka-API broker (Redpanda or Apache Kafka).

* One topic keyed by tenant id: all messages of a tenant land on one partition, so ONE consumer of the group handles a tenant at a time (the consumer's write
  phase is serialised per tenant anyway; spreading a tenant over partitions only made consumers queue on each other's lock) and its events come in publish order.
* At-least-once: ``poll`` hands out one message and commits it when the NEXT ``poll`` (or ``close``) happens. A consumer that dies between the two gets the
  message again; the pipeline already ignores a raw event it has seen (idempotent), so a redelivery is harmless.
* Dead letters go to their own topic with the sanitized reason (never payloads or secrets), and are readable back for triage/replay.
* ``depth`` is what has been published and not yet handed out to this consumer group (end offset - position/committed), summed over partitions. It costs broker round trips,
  so nothing on a request path calls it: ``depth_cached`` returns the value a background probe (its own consumer, its own lock) refreshed every ``depth_refresh_s``.
* A tenant is pinned to one partition by an explicit assignment (``partition_of``, supplied by the caller: stable, distinct tenants on distinct partitions up to the
  partition count) instead of a hash of the key, and consumers use the round-robin assignor, so the partitions of two busy tenants land on different consumers.
* The broker connection settings come from the caller (the API reads them from ``TP_KAFKA_*``, secrets through ``*_FILE``); nothing is logged but categories.

The client library (``kafka-python``) is imported lazily and every client is built through an injectable factory, so tests drive the same code with an in-memory
cluster and, opt-in, with a real Redpanda.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from .queue import DeadLetter, IntakeMessage, QueueFull

log = logging.getLogger("triagepilot.kafka")

DEAD_SUFFIX = ".dead"


class QueueUnavailable(Exception):
    """The broker did not take (or give) the message in time: not backpressure, an outage."""


@dataclass
class KafkaSettings:
    bootstrap: str
    topic: str = "triagepilot.intake"
    group: str = "triagepilot-intake"
    partitions: int = 3
    replication: int = 1
    security_protocol: str = "PLAINTEXT"  # PLAINTEXT | SSL | SASL_PLAINTEXT | SASL_SSL
    sasl_mechanism: str | None = None  # PLAIN | SCRAM-SHA-256 | SCRAM-SHA-512
    sasl_username: str | None = None
    sasl_password: str | None = None
    ssl_cafile: str | None = None
    request_timeout_ms: int = 10_000
    max_poll_records: int = 500  # one poll can return a whole batch (a consumer processes batches, not single messages)
    # Poll-to-commit budget: a consumer that does not poll again within max_poll_interval_ms is evicted from the group (a rebalance, and its partitions' work restarts).
    # The consumer bounds one pass (lock waits, retries, the write itself) well under this (TP_INTAKE_POLL_BUDGET_S, default 120 s), so 300 s leaves 2.5x headroom.
    depth_refresh_s: float = 1.5  # how often the background probe re-reads the backlog (0 = no probe: depth_cached stays None)
    max_poll_interval_ms: int = 300_000
    session_timeout_ms: int = 30_000  # liveness is the heartbeat thread's job, independent of how long a batch takes
    max_depth: int = 1_000_000  # publish refuses (QueueFull) beyond this many undelivered messages, like the other backends

    def client_args(self) -> dict[str, Any]:
        args: dict[str, Any] = {"bootstrap_servers": [b.strip() for b in self.bootstrap.split(",") if b.strip()], "security_protocol": self.security_protocol,
                                "request_timeout_ms": self.request_timeout_ms}
        if self.sasl_mechanism:
            args.update(sasl_mechanism=self.sasl_mechanism, sasl_plain_username=self.sasl_username, sasl_plain_password=self.sasl_password)
        if self.ssl_cafile:
            args["ssl_cafile"] = self.ssl_cafile
        return args


def _lib() -> Any:  # noqa: ANN401
    import kafka  # local import: optional dependency, needed only when the Kafka backend is selected

    return kafka


class KafkaQueue:
    def __init__(self, cfg: KafkaSettings, *, producer_factory: Callable[..., Any] | None = None, consumer_factory: Callable[..., Any] | None = None,
                 admin_factory: Callable[..., Any] | None = None, tp: Callable[[str, int], Any] | None = None, ensure_topics: bool = True,
                 partition_of: Callable[[str], int | None] | None = None) -> None:
        self.cfg = cfg
        self._partition_of = partition_of  # tenant id -> its assigned partition number (taken modulo the topic's partitions); None = the broker's key hash
        self._probe_lock = threading.Lock()
        self._probe_consumer: Any = None
        self._probe_thread: threading.Thread | None = None
        self._depth_cache: tuple[int | None, float] = (None, 0.0)
        self._n_parts: tuple[int, float] = (0, -1e9)
        self._ping_cache: tuple[bool, float] = (False, -1e9)
        self._stop_probe = threading.Event()
        self._lock = threading.RLock()  # KafkaConsumer is not thread-safe
        lib = None if (producer_factory and consumer_factory and admin_factory and tp) else _lib()
        self._producer_f = producer_factory or lib.KafkaProducer
        self._consumer_f = consumer_factory or lib.KafkaConsumer
        self._admin_f = admin_factory or lib.admin.KafkaAdminClient
        self._tp = tp or lib.TopicPartition
        self._new_topic = (lib.admin.NewTopic if lib else None)
        self._producer: Any = None
        self._consumer: Any = None
        self._uncommitted = False
        if ensure_topics:
            self.ensure_topics()

    # ------------------------------------------------------------------ plumbing

    @property
    def dead_topic(self) -> str:
        return self.cfg.topic + DEAD_SUFFIX

    def ensure_topics(self) -> None:
        admin = self._admin_f(**self.cfg.client_args())
        try:
            existing = set(admin.list_topics())
            wanted = [t for t in (self.cfg.topic, self.dead_topic) if t not in existing]
            if self.cfg.topic in existing:
                self._grow_topic(admin)
            if wanted:
                make = self._new_topic or (lambda **kw: kw)
                try:
                    admin.create_topics([make(name=t, num_partitions=self.cfg.partitions if t == self.cfg.topic else 1,
                                              replication_factor=self.cfg.replication) for t in wanted])
                except Exception as e:  # noqa: BLE001 - another process may have created it first
                    if "exists" not in type(e).__name__.lower() and "exists" not in str(e).lower():
                        raise
        finally:
            admin.close()

    def _grow_topic(self, admin: Any) -> None:  # noqa: ANN401
        """An existing topic with fewer partitions than configured is extended (never shrunk): how a deployment scales out. Existing tenants keep their partition."""
        try:
            probe = self._consumer_f(**self.cfg.client_args(), enable_auto_commit=False, consumer_timeout_ms=0)
            try:
                have = len(probe.partitions_for_topic(self.cfg.topic) or ())
            finally:
                probe.close()
            if 0 < have < self.cfg.partitions:
                new = _lib().admin.NewPartitions(self.cfg.partitions) if self._new_topic is not None else {"total_count": self.cfg.partitions}
                admin.create_partitions({self.cfg.topic: new})
                log.info("kafka topic %s grown from %s to %s partitions", self.cfg.topic, have, self.cfg.partitions)
        except Exception as e:  # noqa: BLE001 - not growing is not fatal: the topic works with the partitions it has
            log.warning("kafka topic growth skipped: %s", type(e).__name__)

    def _prod(self) -> Any:  # noqa: ANN401
        if self._producer is None:
            self._producer = self._producer_f(**self.cfg.client_args(), acks="all", retries=3, linger_ms=5, max_block_ms=self.cfg.request_timeout_ms)
        return self._producer

    def _cons(self) -> Any:  # noqa: ANN401
        if self._consumer is None:
            self._consumer = self._consumer_f(self.cfg.topic, **self.cfg.client_args(), group_id=self.cfg.group, enable_auto_commit=False,
                                              auto_offset_reset="earliest", max_poll_records=self.cfg.max_poll_records, consumer_timeout_ms=0,
                                              max_poll_interval_ms=self.cfg.max_poll_interval_ms, session_timeout_ms=self.cfg.session_timeout_ms,
                                              **self._assignor_args(),
                                              heartbeat_interval_ms=max(1000, self.cfg.session_timeout_ms // 10))
        return self._consumer

    def _assignor_args(self) -> dict[str, Any]:
        if self._new_topic is None:
            return {}  # injected (test) clients
        from kafka.coordinator.assignors.roundrobin import RoundRobinPartitionAssignor

        return {"partition_assignment_strategy": (RoundRobinPartitionAssignor,)}

    def _partitions(self) -> int:
        """Partition count of the intake topic, cached for a minute (metadata only)."""
        n, at = self._n_parts
        if n and time.monotonic() - at < 60.0:
            return n
        n = len(self._prod().partitions_for(self.cfg.topic) or ()) or self.cfg.partitions
        self._n_parts = (n, time.monotonic())
        return n

    def _partition_for(self, tenant_id: str) -> int | None:
        if self._partition_of is None:
            return None
        try:
            p = self._partition_of(tenant_id)
            return None if p is None else p % self._partitions()
        except Exception as e:  # noqa: BLE001 - no assignment available: fall back to the key hash rather than refuse the event
            log.warning("kafka partition assignment failed: %s", type(e).__name__)
            return None

    def _enqueue(self, topic: str, key: str, value: str, partition: int | None = None) -> Any:  # noqa: ANN401
        kw: dict[str, Any] = {"partition": partition} if partition is not None else {}
        return self._prod().send(topic, key=key.encode("utf-8"), value=value.encode("utf-8"), **kw)

    def _send(self, topic: str, key: str, value: str, partition: int | None = None) -> None:
        try:
            self._enqueue(topic, key, value, partition).get(timeout=self.cfg.request_timeout_ms / 1000)
        except Exception as e:  # noqa: BLE001
            log.warning("kafka publish failed: %s", type(e).__name__)
            raise QueueUnavailable(type(e).__name__) from e

    # ------------------------------------------------------------------ IntakeQueue

    def publish(self, message: IntakeMessage) -> None:
        if self.cfg.max_depth and self._depth_now() >= self.cfg.max_depth:
            raise QueueFull()
        # keyed by tenant and pinned to the tenant's assigned partition: one consumer per tenant, distinct tenants on distinct partitions (see the module docstring)
        self._send(self.cfg.topic, message.tenant_id, message.dumps(), self._partition_for(message.tenant_id))

    def publish_many(self, messages: list[IntakeMessage]) -> int:
        """All messages of a request in ONE round trip: every send is queued, ONE flush, then each ack is read. Returns how many were acknowledged, counted up to the first
        failure (the rest, if any reached the broker, are idempotent re-deliveries). Raises QueueFull / QueueUnavailable when nothing could be sent."""
        if not messages:
            return 0
        if self.cfg.max_depth and self._depth_now() >= self.cfg.max_depth:
            raise QueueFull()
        try:
            futs = [self._enqueue(self.cfg.topic, m.tenant_id, m.dumps(), self._partition_for(m.tenant_id)) for m in messages]
            self._prod().flush(timeout=self.cfg.request_timeout_ms / 1000)
        except Exception as e:  # noqa: BLE001
            log.warning("kafka publish failed: %s", type(e).__name__)
            raise QueueUnavailable(type(e).__name__) from e
        sent = 0
        for f in futs:
            try:
                f.get(timeout=self.cfg.request_timeout_ms / 1000)
            except Exception as e:  # noqa: BLE001
                log.warning("kafka publish failed: %s", type(e).__name__)
                break
            sent += 1
        if sent == 0:
            raise QueueUnavailable("no message acknowledged")
        return sent

    def poll(self, timeout: float = 0.0) -> IntakeMessage | None:
        with self._lock:
            c = self._cons()
            if self._uncommitted:  # the previous message is done (the caller came back for more): now it may be forgotten
                try:
                    c.commit()
                    self._uncommitted = False
                except Exception as e:  # noqa: BLE001
                    log.warning("kafka commit failed: %s", type(e).__name__)
            try:
                batches = c.poll(timeout_ms=int(timeout * 1000), max_records=1)
            except Exception as e:  # noqa: BLE001
                log.warning("kafka poll failed: %s", type(e).__name__)
                raise QueueUnavailable(type(e).__name__) from e
            for records in batches.values():
                for rec in records:
                    self._uncommitted = True
                    return IntakeMessage.loads(rec.value.decode("utf-8"))
        return None

    def _depth_now(self) -> int:  # the backpressure check reads the probe's value: it must not cost a broker round trip per request
        v = self.depth_cached()
        return 0 if v is None else v

    # ------------------------------------------------------------------ cached depth (the request path never asks the broker)

    def depth_cached(self, max_age_s: float = 30.0) -> int | None:
        """The backlog as of the last probe, or None when there is none yet / it is older than ``max_age_s`` (an unknown backlog is never a reason to refuse a request).
        Starts the probe thread on first use. Never touches the broker itself."""
        if self.cfg.depth_refresh_s <= 0:
            return None
        if self._probe_thread is None:
            with self._probe_lock:
                if self._probe_thread is None:
                    t = threading.Thread(target=self._probe_loop, name="kafka-depth-probe", daemon=True)
                    self._probe_thread = t
                    t.start()
        v, at = self._depth_cache
        return v if v is not None and time.monotonic() - at <= max_age_s else None

    def _probe_loop(self) -> None:
        while not self._stop_probe.is_set():
            try:
                self._depth_cache = (self._probe_depth(), time.monotonic())
            except Exception as e:  # noqa: BLE001 - keep the last value; it ages out
                log.warning("kafka depth probe failed: %s", type(e).__name__)
                self._probe_consumer = None
            self._stop_probe.wait(self.cfg.depth_refresh_s)

    def _probe_depth(self) -> int:
        """end offset - committed offset of the group, over every partition, on the probe's OWN consumer (it never subscribes, so it never joins the group or disturbs
        the real consumer's lock)."""
        c = self._probe_consumer
        if c is None:
            c = self._probe_consumer = self._consumer_f(**self.cfg.client_args(), group_id=self.cfg.group, enable_auto_commit=False, consumer_timeout_ms=0)
        parts = [self._tp(self.cfg.topic, p) for p in sorted(c.partitions_for_topic(self.cfg.topic) or [])]
        if not parts:
            return 0
        end, begin = c.end_offsets(parts), c.beginning_offsets(parts)
        total = 0
        for p in parts:
            committed = c.committed(p)
            total += max(0, end[p] - (committed if committed is not None else begin[p]))
        return total

    def poll_many(self, max_messages: int, timeout: float = 0.0) -> list[IntakeMessage]:
        """Up to ``max_messages`` in ONE broker round trip; the previous batch is committed first (at-least-once: it is committed when the consumer asks for more)."""
        with self._lock:
            c = self._cons()
            if self._uncommitted:
                try:
                    c.commit()
                    self._uncommitted = False
                except Exception as e:  # noqa: BLE001
                    log.warning("kafka commit failed: %s", type(e).__name__)
            try:
                batches = c.poll(timeout_ms=int(timeout * 1000), max_records=max_messages)
            except Exception as e:  # noqa: BLE001
                log.warning("kafka poll failed: %s", type(e).__name__)
                raise QueueUnavailable(type(e).__name__) from e
            out = [IntakeMessage.loads(rec.value.decode("utf-8")) for records in batches.values() for rec in records]
            if out:
                self._uncommitted = True
            return out

    def dead_letter(self, message: IntakeMessage, reason: str) -> None:
        self._send(self.dead_topic, message.tenant_id, json.dumps({"message": asdict(message), "reason": reason}))

    def dead_letters(self) -> list[DeadLetter]:
        """Everything on the dead-letter topic (capped at 1000), read with a private consumer so it never disturbs the intake group."""
        c = self._consumer_f(**self.cfg.client_args(), enable_auto_commit=False, consumer_timeout_ms=0)
        out: list[DeadLetter] = []
        try:
            parts = [self._tp(self.dead_topic, p) for p in sorted(c.partitions_for_topic(self.dead_topic) or [])]
            if not parts:
                return out
            c.assign(parts)
            c.seek_to_beginning(*parts)
            end = c.end_offsets(parts)
            deadline = time.monotonic() + self.cfg.request_timeout_ms / 1000
            while len(out) < 1000 and time.monotonic() < deadline and any(c.position(p) < end[p] for p in parts):
                for records in c.poll(timeout_ms=500, max_records=200).values():
                    for rec in records:
                        d = json.loads(rec.value.decode("utf-8"))
                        out.append(DeadLetter(IntakeMessage(**d["message"]), d["reason"]))
        finally:
            c.close()
        return out

    def depth(self) -> int:
        with self._lock:
            c = self._cons()
            try:
                parts = [self._tp(self.cfg.topic, p) for p in sorted(c.partitions_for_topic(self.cfg.topic) or [])]
                if not parts:
                    return 0
                end = c.end_offsets(parts)
                begin = c.beginning_offsets(parts)
                assigned = set(c.assignment() or ())
                total = 0
                for p in parts:
                    if p in assigned:
                        pos = c.position(p)
                    else:
                        committed = c.committed(p)
                        pos = committed if committed is not None else begin[p]
                    total += max(0, end[p] - pos)
                return total
            except Exception as e:  # noqa: BLE001
                raise QueueUnavailable(type(e).__name__) from e

    def ping(self) -> bool:
        """Is the broker answering? Read by /readyz and GET /system/health, so it must be cheap: a successful depth probe in the last 10 s is the answer (the probe is a real
        broker round trip on a long-lived connection). Only without one is the broker asked directly (a new admin connection, metadata, close: tens of ms of CPU), and
        a healthy answer is itself reused for 5 s."""
        if self.cfg.depth_refresh_s > 0:
            self.depth_cached()  # (starts the probe)
            if self._depth_cache[0] is not None and time.monotonic() - self._depth_cache[1] <= 10.0:
                return True
        now = time.monotonic()
        ok, at = self._ping_cache
        if ok and now - at < 5.0:  # only a healthy answer is reused: an outage is re-checked every time, so recovery shows at once
            return True
        try:
            admin = self._admin_f(**self.cfg.client_args())
            try:
                ok = bool(admin.list_topics() is not None)
            finally:
                admin.close()
        except Exception:  # noqa: BLE001
            ok = False
        self._ping_cache = (ok, now)
        return ok

    def close(self) -> None:
        self._stop_probe.set()
        if self._probe_consumer is not None:
            try:
                self._probe_consumer.close()
            except Exception:  # noqa: BLE001
                pass
            self._probe_consumer = None
        with self._lock:
            if self._consumer is not None:
                try:
                    if self._uncommitted:
                        self._consumer.commit()
                finally:
                    self._consumer.close()
                    self._consumer = None
            if self._producer is not None:
                self._producer.close()
                self._producer = None
