"""IntakeQueue: durable-intake seam standing in for Kafka/Redpanda (spec 8.2).

Implementations: in-process (default, laptop) and Redis lists. Messages carry the tenant id,
so consumers never infer tenancy from payloads. Failed messages go to a dead-letter list with
the failure reason so they can be triaged and replayed.
"""

from __future__ import annotations

import json
import queue
import threading
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol


@dataclass
class IntakeMessage:
    id: str
    tenant_id: str
    source: str
    raw_event_id: str
    correlation_id: str
    attempts: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    def dumps(self) -> str:
        return json.dumps(asdict(self))

    @staticmethod
    def loads(text: str) -> IntakeMessage:
        return IntakeMessage(**json.loads(text))


@dataclass
class DeadLetter:
    message: IntakeMessage
    reason: str  # sanitized category, never raw payloads/secrets


class IntakeQueue(Protocol):
    def publish(self, message: IntakeMessage) -> None: ...

    def poll(self, timeout: float = 0.0) -> IntakeMessage | None: ...

    def dead_letter(self, message: IntakeMessage, reason: str) -> None: ...

    def dead_letters(self) -> list[DeadLetter]: ...

    def depth(self) -> int: ...

    def ping(self) -> bool: ...


class InProcessQueue:
    def __init__(self, maxsize: int = 10_000):
        self._q: queue.Queue[IntakeMessage] = queue.Queue(maxsize=maxsize)
        self._dead: list[DeadLetter] = []
        self._lock = threading.Lock()

    def publish(self, message: IntakeMessage) -> None:
        try:
            self._q.put_nowait(message)
        except queue.Full as exc:  # backpressure: caller maps to RATE_LIMITED
            raise QueueFull() from exc

    def poll(self, timeout: float = 0.0) -> IntakeMessage | None:
        try:
            return self._q.get(timeout=timeout) if timeout else self._q.get_nowait()
        except queue.Empty:
            return None

    def dead_letter(self, message: IntakeMessage, reason: str) -> None:
        with self._lock:
            self._dead.append(DeadLetter(message, reason))

    def dead_letters(self) -> list[DeadLetter]:
        with self._lock:
            return list(self._dead)

    def depth(self) -> int:
        return self._q.qsize()

    def ping(self) -> bool:
        return True


class QueueFull(Exception):
    pass


class RedisQueue:
    """Redis list backed queue. Keys are namespaced; no authoritative state lives only here."""

    def __init__(self, url: str, namespace: str = "triagepilot:intake", maxlen: int = 100_000):
        import redis  # local import: optional dependency at runtime
        from redis.backoff import NoBackoff
        from redis.maint_notifications import MaintNotificationsConfig
        from redis.retry import Retry

        # A plain Redis: no maintenance-notification handshake (an extra round trip at every connection setup that timed out under CPU throttling), a real connect timeout,
        # one retry of a failed connect/command, and a clean QueueUnavailable (a retryable 503 at the API) instead of a raw redis exception.
        self._r = redis.Redis.from_url(url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2, retry=Retry(NoBackoff(), 1),
                                       maint_notifications_config=MaintNotificationsConfig(enabled=False), protocol=2)
        self._key = f"{namespace}:q"
        self._dead_key = f"{namespace}:dead"
        self._maxlen = maxlen

    def publish(self, message: IntakeMessage) -> None:
        import redis

        try:
            if self._r.llen(self._key) >= self._maxlen:
                raise QueueFull()
            self._r.rpush(self._key, message.dumps())
        except redis.RedisError as exc:
            from .kafka_queue import QueueUnavailable

            raise QueueUnavailable(f"redis queue unavailable ({type(exc).__name__})") from exc

    def poll(self, timeout: float = 0.0) -> IntakeMessage | None:
        if timeout:
            item = self._r.blpop([self._key], timeout=max(1, int(timeout)))
            raw = item[1] if item else None
        else:
            raw = self._r.lpop(self._key)
        return IntakeMessage.loads(raw) if raw else None

    def dead_letter(self, message: IntakeMessage, reason: str) -> None:
        self._r.rpush(self._dead_key, json.dumps({"message": asdict(message), "reason": reason}))

    def dead_letters(self) -> list[DeadLetter]:
        out = []
        for raw in self._r.lrange(self._dead_key, 0, 999):
            d = json.loads(raw)
            out.append(DeadLetter(IntakeMessage(**d["message"]), d["reason"]))
        return out

    def depth(self) -> int:
        return int(self._r.llen(self._key))

    def ping(self) -> bool:
        try:
            return bool(self._r.ping())
        except Exception:
            return False


def make_queue(redis_url: str | None, *, backend: str = "auto", kafka: Any = None, partition_of: Any = None) -> IntakeQueue:  # noqa: ANN401
    """``auto``: Redis when a URL is configured *and* reachable, otherwise in-process (the laptop default). An EXPLICIT backend never falls back silently: a
    misconfigured ``redis``/``kafka`` raises, so a deployment cannot believe it is durable while it is running in memory. ``kafka`` takes a ``KafkaSettings``."""
    if backend == "memory":
        return InProcessQueue()
    if backend == "kafka":
        from .kafka_queue import KafkaQueue

        if kafka is None:
            raise ValueError("queue backend 'kafka' needs TP_KAFKA_BOOTSTRAP")
        return KafkaQueue(kafka, partition_of=partition_of)  # tenant id -> its assigned partition (None: the broker's key hash)
    if backend == "redis":
        if not redis_url:
            raise ValueError("queue backend 'redis' needs TP_REDIS_URL")
        q = RedisQueue(redis_url)
        if not q.ping():
            raise ConnectionError("redis queue is not reachable")
        return q
    if backend != "auto":
        raise ValueError(f"unknown queue backend {backend!r}")
    if redis_url:
        try:
            q = RedisQueue(redis_url)
            if q.ping():
                return q
        except Exception:
            pass
    return InProcessQueue()
