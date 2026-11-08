"""Ingest orchestration: envelope -> raw preservation (hash-addressed) -> processing -> partial-acceptance report."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.ingestion import EnvelopeError, Rejection, serialize_event, sha256_hex, validate_batch
from triagepilot.normalization import supported_sources
from triagepilot.telemetry import utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.runtime_services import blobs, enrichment
from triagepilot_api.db.models import RawEventRow
from triagepilot_api.detection.incidents import refresh_incidents
from triagepilot_api.intake.pipeline import IdFactory, ProcessOutcome, finalize_alerts, process_raw
from triagepilot_api.trust import audit

INTERNAL_SOURCES = {"decoy"}  # minted by the backend only (never accepted from outside)


class TenantBusy(Exception):
    """A consumer waited ``intake_lock_wait_s`` for its tenant's write turn. Transient: the whole batch is retried after a backoff (never event by event)."""


def take_tenant_turn(db: Session, tenant_id: str, *, wait_s: float | None = None, on_wait: Any = None) -> None:  # noqa: ANN401
    """One ingest transaction per tenant at a time (a transaction-scoped advisory lock). Concurrent batches of one tenant touch the same alerts, incidents,
    assets and rollup rows; letting them interleave only produces row-lock convoys, unique-key races and timeouts. Serialised, each batch runs at full speed, the
    next one waits its turn for at most ``ingest_queue_wait_ms`` (then a 503 with Retry-After), and different tenants never wait for each other. SQLite already
    serialises writers.

    ``wait_s`` (the intake consumers): wait for the turn by polling ``pg_try_advisory_xact_lock`` instead of blocking inside the server, for up to ``wait_s`` seconds,
    then raise ``TenantBusy``. There is no ``lock_timeout`` error to misread as a bad event, and the wait is bounded by the caller's poll budget."""
    if db.get_bind().dialect.name != "postgresql":
        return
    import time

    from sqlalchemy import text

    s = get_settings()
    if wait_s is not None:
        db.execute(text(f"SET LOCAL lock_timeout = {int(s.db_lock_timeout_ms)}"))
        end, pause = time.monotonic() + wait_s, 0.02
        while not db.execute(text("SELECT pg_try_advisory_xact_lock(hashtext(:k))"), {"k": f"ingest:{tenant_id}"}).scalar():
            if time.monotonic() >= end:
                raise TenantBusy(tenant_id)
            if on_wait is not None:
                on_wait()  # (the caller's heartbeat: waiting for the turn is alive)
            time.sleep(pause)
            pause = min(pause * 2, 0.25)
        return
    db.execute(text(f"SET LOCAL lock_timeout = {int(s.ingest_queue_wait_ms)}"))  # bounds the wait for the advisory lock
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"ingest:{tenant_id}"})
    db.execute(text(f"SET LOCAL lock_timeout = {int(s.db_lock_timeout_ms)}"))  # back to the normal row-lock limit for the work itself


def ingest_batch(
    db: Session, *, tenant_id: str, actor: str, source: str, events: Any, ingest_key: str | None,
    correlation_id: str, source_ip: str | None, ids: IdFactory | None = None, turn_wait_s: float | None = None,
) -> dict[str, Any]:
    """``turn_wait_s`` (background callers: connector polls and backfills): wait for the tenant's turn by polling for up to that many seconds, then raise ``TenantBusy`` (a transient
    condition the caller retries), instead of the request path's short blocking wait (``ingest_queue_wait_ms``, then a lock-timeout error and a 503)."""
    ids = ids or IdFactory()
    take_tenant_turn(db, tenant_id, wait_s=turn_wait_s)
    external = [s for s in supported_sources() if s not in INTERNAL_SOURCES]  # 'decoy' events are minted by the backend only
    if source not in external:
        raise ApiError("VALIDATION_ERROR", f"unsupported source '{source}'", [{"supported": external}])
    try:
        validate_batch(events)
    except EnvelopeError as exc:
        raise ApiError("VALIDATION_ERROR", exc.message) from exc

    accepted = duplicates = 0
    rejected: list[dict[str, Any]] = []
    new_alerts = 0
    touched: set[str] = set()
    store, enrich = blobs(), enrichment()
    created: dict[str, dict[str, Any]] = {}
    arrived: dict[str, list[Any]] = {}  # alert id -> the new events of this batch (a decoy-tripped alert is rescored in full: it is not listed)
    for index, event in enumerate(events):
        data, rej = serialize_event(index, event)
        if rej is not None or data is None:
            rejected.append((rej or Rejection(index, "INVALID", "invalid event")).as_dict())
            continue
        digest = sha256_hex(data)
        prior = db.execute(
            select(RawEventRow.id).where(
                RawEventRow.tenant_id == tenant_id, RawEventRow.source == source, RawEventRow.payload_hash == digest,
                RawEventRow.mapping_status.in_(["mapped", "partial", "duplicate"]),
            ).limit(1)
        ).first()
        if prior:  # identical payload already preserved: replay, not a new alert occurrence
            duplicates += 1
            continue
        ref, _ = store.put(tenant_id, data)  # raw payload preserved before any parsing (FR-004)
        raw = RawEventRow(
            id=ids.new("raw", tenant_id), tenant_id=tenant_id, source=source, received_at=utcnow(), payload_ref=ref,
            payload_hash=digest, size_bytes=len(data), mapping_status="pending", parse_issues=[],
            retention_class="raw_30d", ingest_key=ingest_key, correlation_id=correlation_id,
        )
        db.add(raw)
        db.flush()
        out: ProcessOutcome = process_raw(db, store, enrich, ids, raw, actor=actor, correlation_id=correlation_id, defer_scoring=True)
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
            rejected.append({"index": index, "code": out.code or "PARSE_ERROR", "message": out.message or "rejected"})
    finalize_alerts(db, enrich, tenant_id, created, touched, actor=actor, correlation_id=correlation_id, new_events=arrived)  # score + correlate each alert ONCE per batch
    refresh_incidents(db, tenant_id, touched, correlation_id=correlation_id, batch_events=arrived)
    audit.record(
        db, tenant_id=tenant_id, actor=actor, action="ingest.batch", resource=f"source:{source}",
        correlation_id=correlation_id, source_ip=source_ip,
        details={"accepted": accepted, "duplicates": duplicates, "rejected": len(rejected), "new_alerts": new_alerts,
                 "idempotency_key": ingest_key},
    )
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected}
