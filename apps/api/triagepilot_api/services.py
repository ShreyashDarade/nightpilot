"""Process-wide singletons: blob store, intake queue, mock EDR, enrichment. Built lazily from settings."""

from __future__ import annotations

import threading

from tp_connectors import MockEDR
from tp_ingestion import BlobStore, IntakeQueue, LocalBlobStore, make_queue

from .config import get_settings
from .pipeline import Enrichment

_lock = threading.Lock()
_blobs: BlobStore | None = None
_queue: IntakeQueue | None = None
_edr: MockEDR | None = None
_enrich: Enrichment | None = None


def blobs() -> BlobStore:
    global _blobs
    with _lock:
        if _blobs is None:
            _blobs = LocalBlobStore(get_settings().blob_dir)
        return _blobs


def queue() -> IntakeQueue:
    global _queue
    with _lock:
        if _queue is None:
            _queue = make_queue(get_settings().redis_url)
        return _queue


def edr() -> MockEDR:
    global _edr
    with _lock:
        if _edr is None:
            _edr = MockEDR()
        return _edr


def enrichment() -> Enrichment:
    global _enrich
    with _lock:
        if _enrich is None:
            _enrich = Enrichment.default()
        return _enrich


def reset_for_tests() -> None:
    global _blobs, _queue, _edr, _enrich
    with _lock:
        _blobs = _queue = _edr = _enrich = None
