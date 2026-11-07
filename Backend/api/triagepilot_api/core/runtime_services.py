"""Process-wide singletons: blob store, intake queue, mock EDR, enrichment. Built lazily from settings."""

from __future__ import annotations

import threading

from tp_connectors import MockEDR
from tp_ingestion import BlobStore, IntakeQueue, KafkaSettings, LocalBlobStore, make_queue

from triagepilot_api.core.config import get_settings
from triagepilot_api.intake.pipeline import Enrichment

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
            st = get_settings()
            kafka = KafkaSettings(
                bootstrap=st.kafka_bootstrap, topic=st.kafka_topic, group=st.kafka_group, partitions=st.kafka_partitions, security_protocol=st.kafka_security_protocol,
                sasl_mechanism=st.kafka_sasl_mechanism, sasl_username=st.kafka_sasl_username, sasl_password=st.kafka_sasl_password, ssl_cafile=st.kafka_ca_file,
                max_poll_interval_ms=st.kafka_max_poll_interval_ms, session_timeout_ms=st.kafka_session_timeout_ms, depth_refresh_s=st.kafka_depth_refresh_s,
            ) if st.kafka_bootstrap else None
            from triagepilot_api.tenancy.tenant_partitions import partition_of

            _queue = make_queue(st.redis_url, backend=st.queue_backend, kafka=kafka, partition_of=partition_of)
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
