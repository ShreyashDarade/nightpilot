"""Ingestion plane building blocks: BlobStore, IntakeQueue, envelope validation."""

from .blobstore import BlobIntegrityError, BlobStore, LocalBlobStore, sha256_hex
from .envelope import (
    MAX_BATCH_EVENTS,
    MAX_EVENT_BYTES,
    MAX_REQUEST_BYTES,
    EnvelopeError,
    Rejection,
    serialize_event,
    validate_batch,
    validate_idempotency_key,
)
from .kafka_queue import KafkaQueue, KafkaSettings, QueueUnavailable
from .queue import DeadLetter, InProcessQueue, IntakeMessage, IntakeQueue, QueueFull, RedisQueue, make_queue

__all__ = [
    "MAX_BATCH_EVENTS",
    "MAX_EVENT_BYTES",
    "MAX_REQUEST_BYTES",
    "BlobIntegrityError",
    "BlobStore",
    "DeadLetter",
    "EnvelopeError",
    "InProcessQueue",
    "IntakeMessage",
    "IntakeQueue",
    "KafkaQueue",
    "KafkaSettings",
    "LocalBlobStore",
    "QueueFull",
    "QueueUnavailable",
    "RedisQueue",
    "Rejection",
    "make_queue",
    "serialize_event",
    "sha256_hex",
    "validate_batch",
    "validate_idempotency_key",
]
