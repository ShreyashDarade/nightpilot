"""Runs the pull connectors (Wazuh, Elastic Security): poll on a schedule, ingest through the normal pipeline, keep the cursor and the health.

Shape of one poll (never holds a database write lock while it waits for the network):

1. short read: load the connector, its secret (read at EVERY poll, so a rotated or revoked credential takes effect on the next one) and cursor;
2. network: :func:`triagepilot.connectors.polling.poll` through the SSRF-guarded client;
3. one write transaction: ingest what was fetched (the normal ``ingest_batch``: raw preservation, hash de-duplication, normalization, scoring),
   move the cursor to exactly what was handed over, update the health, audit state transitions.

A crash between 2 and 3 only means the same documents are fetched again (de-duplicated), so ingestion is at-least-once and idempotent.
Backfill jobs run the same engine over an explicit window and never touch the live cursor.
"""

from __future__ import annotations

import logging
import ssl
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select

from triagepilot.connectors import polling
from triagepilot.connectors.polling import Cursor, PollOutcome, SourceError
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core import net_guard
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import (
    ConnectorJobRow,
    ConnectorRow,
    ConnectorStateRow,
    DeadLetterRow,
    TenantRow,
)
from triagepilot_api.intake.ingest_service import TenantBusy, ingest_batch
from triagepilot_api.intake.pipeline import IdFactory
from triagepilot_api.trust import audit, secret_store
from triagepilot_api.work import notifications

log = logging.getLogger("triagepilot.connectors")

PULL_TYPES = tuple(polling.SOURCES)
MIN_INTERVAL_S = 15
BACKOFF_BASE_S = 30
BACKOFF_MAX_S = 900
BATCH = 500  # triagepilot.ingestion.MAX_BATCH_EVENTS

_client_factory: Callable[[dict[str, Any]], httpx.Client] | None = None


def set_client_factory(factory: Callable[[dict[str, Any]], httpx.Client] | None) -> None:
    """Tests (and the real-container checks) inject their own transport; production always uses the guarded client."""
    global _client_factory
    _client_factory = factory


def _client(config: dict[str, Any], timeout_s: float) -> httpx.Client:
    if _client_factory is not None:
        return _client_factory(config)
    s = get_settings()
    inner = None
    if config.get("verify_tls") is False:
        if s.env == "prod":
            raise SourceError("config_invalid", detail="verify_tls=false is not allowed in prod")
        inner = httpx.HTTPTransport(verify=False, retries=0)  # noqa: S501 - dev/test lab sources with self-signed certificates only
    elif (pem_text := str(config.get("ca_pem") or "").strip()):
        # an indexer with a private or self-signed certificate: trust exactly this certificate (or CA bundle). Verification and host name checking stay ON (SNI is kept by the
        # guarded transport); the same pattern as response/wazuh_runtime.build(). The text was validated when the connector was saved and is never logged.
        try:
            context = ssl.create_default_context(cadata=pem_text)
        except (ssl.SSLError, ValueError):
            raise SourceError("config_invalid", detail="the connector's CA certificate is not usable") from None
        inner = httpx.HTTPTransport(verify=context, retries=0)
    return net_guard.guarded_client(timeout=timeout_s, settings=s, transport=inner)


def interval_s(config: dict[str, Any]) -> int:
    try:
        return max(MIN_INTERVAL_S, int(config.get("poll_interval_s", 60)))
    except (TypeError, ValueError):
        return 60


def _state(db, tenant_id: str, connector_id: str) -> ConnectorStateRow:  # noqa: ANN001
    st = db.get(ConnectorStateRow, connector_id)
    if st is None:
        st = ConnectorStateRow(connector_id=connector_id, tenant_id=tenant_id, cursor={}, consecutive_failures=0, events_total=0, rejects_total=0)
        db.add(st)
        db.flush()
    return st


def reset_state(db, tenant_id: str, connector_id: str) -> None:  # noqa: ANN001
    """After a credential or config change: forget backoff and the auth block (the cursor is kept: no data is re-read from scratch)."""
    st = _state(db, tenant_id, connector_id)
    st.next_attempt_at, st.consecutive_failures, st.blocked_config_version = None, 0, None


def _backoff(failures: int) -> int:
    return min(BACKOFF_MAX_S, BACKOFF_BASE_S * (2 ** max(0, failures - 1)))


def _status(st: ConnectorStateRow) -> str:
    if st.blocked_config_version is not None or st.consecutive_failures >= 3:
        return "failing"
    if st.consecutive_failures >= 1:
        return "degraded"
    return "healthy"


def _write_health(row: ConnectorRow, st: ConnectorStateRow, now: datetime, caught_up: bool | None) -> None:
    cur = Cursor.from_json(st.cursor)
    h = dict(row.health or {})
    h["status"] = _status(st)
    h["last_success_at"] = st.last_success_at.isoformat() if st.last_success_at else h.get("last_success_at")
    h["last_error_category"] = st.last_error_category
    h["cursor_at"] = cur.ts.isoformat() if cur.ts else None
    if caught_up is True:
        h["lag_seconds"] = 0
    elif cur.ts is not None:
        h["lag_seconds"] = max(0, int((now - cur.ts).total_seconds()))
    row.health = h


def is_due(row: ConnectorRow, st: ConnectorStateRow | None, now: datetime) -> bool:
    if row.paused or row.type not in PULL_TYPES or not (row.config or {}).get("base_url") or (row.config or {}).get("poll_enabled") is False:
        return False
    if st is None:
        return True
    if st.blocked_config_version is not None and st.blocked_config_version == row.config_version:
        return False  # the credential was refused: nothing to do until someone changes it
    return st.next_attempt_at is None or st.next_attempt_at <= now


def _dead_letter(db, tenant_id: str, connector: ConnectorRow, outcome: PollOutcome, now: datetime) -> None:  # noqa: ANN001
    by_reason: dict[str, int] = {}
    for r in outcome.rejects:
        by_reason[r.reason] = by_reason.get(r.reason, 0) + 1
    for reason, n in by_reason.items():  # counts only: never document content
        db.add(DeadLetterRow(id=new_id("dlq"), tenant_id=tenant_id, source=connector.type, raw_event_id=None, reason_code=reason.upper()[:64],
                             detail=f"connector {connector.id}: {n} document(s) from the source could not be used ({reason})", created_at=now))


def _ingest(db, tenant_id: str, connector: ConnectorRow, docs: list[polling.Doc], key: str, rid: str) -> dict[str, int]:  # noqa: ANN001
    totals = {"accepted": 0, "duplicates": 0, "rejected": 0}
    ids = IdFactory()
    for i in range(0, len(docs), BATCH):
        chunk = [d.source for d in docs[i:i + BATCH]]
        res = ingest_batch(db, tenant_id=tenant_id, actor=f"connector:{connector.id}", source=connector.type, events=chunk,
                           ingest_key=f"{key}:{i // BATCH}", correlation_id=rid, source_ip=None, ids=ids, turn_wait_s=float(get_settings().intake_lock_wait_s))
        totals["accepted"] += int(res["accepted"])
        totals["duplicates"] += int(res["duplicates"])
        totals["rejected"] += len(res["rejected"])
    return totals


def _secret_of(tenant_id: str, row: ConnectorRow) -> str | None:
    with tenant_session(tenant_id, read_only=True) as db:
        return secret_store.get(db, tenant_id, row.secret_ref)


def poll_connector(tenant_id: str, connector_id: str, *, now: datetime | None = None, force: bool = False) -> dict[str, Any]:
    """One poll cycle. Returns a small summary (``skipped`` with a reason when nothing was due). Safe to call from several processes: the write
    transaction re-reads the state, and ingestion is idempotent."""
    now = now or utcnow()
    with tenant_session(tenant_id, read_only=True) as db:
        row = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.id == connector_id)).scalar_one_or_none()
        if row is None:
            return {"skipped": "not_found"}
        st = db.get(ConnectorStateRow, connector_id)
        if row.type not in PULL_TYPES:
            return {"skipped": "not_a_pull_connector"}
        if row.paused:
            return {"skipped": "paused"}
        if (row.config or {}).get("poll_enabled") is False:
            return {"skipped": "polling_disabled"}
        if not force and not is_due(row, st, now):
            return {"skipped": "not_due"}
        ctype, config, version, ref = row.type, dict(row.config or {}), row.config_version, row.secret_ref
        cursor = Cursor.from_json(st.cursor if st else None)
        secret = secret_store.get(db, tenant_id, ref)
    cfg = polling.settings_from(config)
    outcome = PollOutcome(cursor=cursor)
    try:
        if not config.get("base_url"):
            raise SourceError("config_invalid", detail="base_url is required")
        source = polling.source_for(ctype, config, secret)
        outcome = polling.poll(source, _client(config, cfg.timeout_s), cursor, now, cfg)
    except SourceError as e:
        outcome.error = e
    return _record(tenant_id, connector_id, version, outcome, now)


def _record(tenant_id: str, connector_id: str, version: int, outcome: PollOutcome, now: datetime) -> dict[str, Any]:
    rid = new_id("req")
    with tenant_session(tenant_id) as db:
        row = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.id == connector_id).with_for_update()).scalar_one_or_none()
        if row is None:
            return {"skipped": "not_found"}
        st = _state(db, tenant_id, connector_id)
        prev_status, prev_cat = _status(st), st.last_error_category
        totals = {"accepted": 0, "duplicates": 0, "rejected": 0}
        if outcome.docs:
            totals = _ingest(db, tenant_id, row, outcome.docs, f"poll:{connector_id}", rid)
            st.events_total += totals["accepted"]
        if outcome.rejects:
            _dead_letter(db, tenant_id, row, outcome, now)
            st.rejects_total += len(outcome.rejects)
        st.cursor = outcome.cursor.as_json()
        st.last_poll_at = now
        err = outcome.error
        if err is None:
            st.consecutive_failures, st.last_error_category, st.last_success_at = 0, None, now
            st.blocked_config_version = None
            st.next_attempt_at = now if not outcome.caught_up else now + timedelta(seconds=interval_s(row.config or {}))  # a backlog is drained without waiting
        else:
            st.last_error_category, st.last_error_at = err.category, now
            if err.category in ("auth_failed", "forbidden", "config_invalid", "outbound_blocked"):
                st.blocked_config_version = version  # retrying cannot help until the credential/config changes
                st.consecutive_failures += 1
                st.next_attempt_at = None
            elif err.category == "rate_limited":
                st.next_attempt_at = now + timedelta(seconds=err.retry_after_s if err.retry_after_s is not None else 60)
            else:
                st.consecutive_failures += 1
                st.next_attempt_at = now + timedelta(seconds=max(_backoff(st.consecutive_failures), err.retry_after_s or 0))
            if outcome.docs:  # partial progress before the error is still progress
                st.last_success_at = now
        _write_health(row, st, now, outcome.caught_up if err is None else None)
        new_status = _status(st)
        if new_status == "failing" and prev_status != "failing":
            notifications.emit(db, tenant_id, "connector.failing", {
                "connector_id": connector_id, "type": row.type, "name": row.name[:120], "status": "failing", "last_error_category": st.last_error_category,
                "consecutive_failures": st.consecutive_failures, "path": f"/v1/connectors/{connector_id}/health"},
                dedup_key=f"connector.failing:{connector_id}:{now.isoformat()}")
        if st.last_error_category != prev_cat or new_status != prev_status:
            if err is not None:
                audit.record(db, tenant_id=tenant_id, actor=f"connector:{connector_id}", action="connector.poll_failed", resource=f"connector:{connector_id}",
                             correlation_id=rid, result="failure", details={"category": err.category, "status": new_status, "failures": st.consecutive_failures})
                if err.category == "outbound_blocked":
                    audit.outbound_blocked(db, tenant_id=tenant_id, actor=f"connector:{connector_id}", kind="connector", reason=err.detail or "blocked",
                                           correlation_id=rid)
            elif prev_cat is not None:
                audit.record(db, tenant_id=tenant_id, actor=f"connector:{connector_id}", action="connector.recovered", resource=f"connector:{connector_id}",
                             correlation_id=rid, details={"was": prev_cat})
        db.flush()
        return {"connector_id": connector_id, "fetched": len(outcome.docs), "pages": outcome.pages, "caught_up": outcome.caught_up, "rejected_docs": len(outcome.rejects),
                "error": err.category if err else None, "status": new_status, **totals}


def run_due(now: datetime | None = None, *, max_connectors: int = 200, tenant_ids: list[str] | None = None) -> list[dict[str, Any]]:
    """Poll everything that is due, across tenants (or only ``tenant_ids``). Called by the background loop on the lease holder (and by tests)."""
    now = now or utcnow()
    results: list[dict[str, Any]] = []
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in tenant_ids]
    for tid in tenants:
        with tenant_session(tid, read_only=True) as db:
            due = [(r.id, r) for r in db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tid, ConnectorRow.type.in_(PULL_TYPES))).scalars()
                   if is_due(r, db.get(ConnectorStateRow, r.id), now)]
            ids = [i for i, _ in due]
        for cid in ids:
            if len(results) >= max_connectors:
                return results
            try:
                results.append(poll_connector(tid, cid, now=now))
            except Exception as e:  # noqa: BLE001 - one connector must never stop the others
                if is_busy(e):  # the poll's transaction rolled back whole (the cursor did not move) and the connector is still due: the next tick polls it again
                    log.warning("connector poll deferred: %s (the tenant is busy; polled again on the next tick)", type(e).__name__)
                else:
                    log.error("connector poll crashed", exc_info=True)
        results.extend(run_jobs(tid, now))
    return results


# ------------------------------------------------------------------ backfill


def run_jobs(tenant_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
    out = []
    cutoff = (now or utcnow()) - timedelta(seconds=STUCK_JOB_S)
    with tenant_session(tenant_id, read_only=True) as db:
        stuck = list(db.execute(select(ConnectorJobRow.id).where(ConnectorJobRow.tenant_id == tenant_id, ConnectorJobRow.status == "running",
                                                                 ConnectorJobRow.started_at < cutoff)).scalars())
    for jid in stuck:  # a process died mid-job: release it so the connector can be backfilled again
        out.append(_fail_job(tenant_id, jid, "interrupted"))
    with tenant_session(tenant_id, read_only=True) as db:
        ids = list(db.execute(select(ConnectorJobRow.id).where(ConnectorJobRow.tenant_id == tenant_id, ConnectorJobRow.status == "queued")
                              .order_by(ConnectorJobRow.created_at).limit(5)).scalars())
    for jid in ids:
        try:
            out.append(run_backfill(tenant_id, jid, now=now))
        except Exception:  # noqa: BLE001
            log.error("backfill crashed", exc_info=True)
    return out


STUCK_JOB_S = 3600  # a job "running" for longer than this was abandoned by a process that died


MAX_BUSY_RETRIES = 5  # a backfill that keeps meeting a busy tenant is queued again this many times (each time it already waited intake_lock_wait_s for the turn; the worker's next tick runs it), then fails as "tenant_busy"


def _sqlstate(exc: BaseException) -> str | None:
    orig = getattr(exc, "orig", None)
    return getattr(orig, "sqlstate", getattr(orig, "pgcode", None))


def is_busy(exc: BaseException) -> bool:
    """The tenant (or a row) was busy: transient, retry later. ``TenantBusy`` = another ingest held the tenant's turn for the whole wait; SQLSTATE 55P03 = a lock timeout somewhere else."""
    return isinstance(exc, TenantBusy) or (type(exc).__name__ == "OperationalError" and _sqlstate(exc) == "55P03")


def _failure_category(exc: BaseException) -> str:
    """A sanitized reason for the job record: a category, never the exception text (which can carry SQL, hosts or document content)."""
    name = type(exc).__name__
    if isinstance(exc, TenantBusy):
        return "tenant_busy"
    if name in ("IntegrityError", "UniqueViolation"):
        return "write_conflict"
    if name == "OperationalError" and _sqlstate(exc) in ("55P03", "57014"):
        return "database_busy"  # a lock or statement timeout: the database is up, it was busy
    if name in ("OperationalError", "TimeoutError", "DBAPIError"):
        return "database_unavailable"
    return "internal_error"


def _requeue_busy_job(tenant_id: str, job_id: str) -> dict[str, Any]:
    """The job met a busy tenant: put it back to ``queued`` (the worker's next tick runs it again; ingestion is idempotent, nothing is lost or doubled) up to MAX_BUSY_RETRIES times, then fail it
    with a clear category. A FRESH transaction, like ``_fail_job``."""
    rid = new_id("req")
    with tenant_session(tenant_id) as db:
        job = db.execute(select(ConnectorJobRow).where(ConnectorJobRow.tenant_id == tenant_id, ConnectorJobRow.id == job_id).with_for_update()).scalar_one_or_none()
        if job is None or job.status != "running":
            return {"job_id": job_id, "status": job.status if job else "missing"}
        tries = int((job.progress or {}).get("busy_retries", 0)) + 1
        if tries > MAX_BUSY_RETRIES:
            job.status, job.error_category, job.finished_at = "failed", "tenant_busy", utcnow()
            audit.record(db, tenant_id=tenant_id, actor=f"connector:{job.connector_id}", action="connector.backfill_finished", resource=f"connector_job:{job_id}",
                         correlation_id=rid, result="failure", details={"status": "failed", "error": "tenant_busy", "busy_retries": tries - 1})
            return {"job_id": job_id, "status": "failed", "error": "tenant_busy"}
        job.status, job.started_at, job.progress = "queued", None, {**(job.progress or {}), "busy_retries": tries}
        return {"job_id": job_id, "status": "queued", "retry": "tenant_busy", "busy_retries": tries}


def _fail_job(tenant_id: str, job_id: str, category: str) -> dict[str, Any]:
    """Mark a job failed in a FRESH transaction (the one that crashed is rolled back) so it never stays 'running' and blocks later backfills."""
    rid = new_id("req")
    with tenant_session(tenant_id) as db:
        job = db.execute(select(ConnectorJobRow).where(ConnectorJobRow.tenant_id == tenant_id, ConnectorJobRow.id == job_id).with_for_update()).scalar_one_or_none()
        if job is None or job.status in ("succeeded", "failed"):
            return {"job_id": job_id, "status": job.status if job else "missing"}
        job.status, job.error_category, job.finished_at = "failed", category, utcnow()
        audit.record(db, tenant_id=tenant_id, actor=f"connector:{job.connector_id}", action="connector.backfill_finished", resource=f"connector_job:{job_id}",
                     correlation_id=rid, result="failure", details={"status": "failed", "error": category})
    return {"job_id": job_id, "status": "failed", "error": category}


def run_backfill(tenant_id: str, job_id: str, *, now: datetime | None = None) -> dict[str, Any]:
    """Re-read [from, to] from the source. Same engine, explicit window, never moves the live cursor; replay-safe by hash de-duplication.
    ANY exception ends the job as ``failed`` with a sanitized category (it used to stay 'running' for ever and block every later backfill with 409)."""
    try:
        return _run_backfill(tenant_id, job_id, now=now)
    except Exception as e:  # noqa: BLE001
        if is_busy(e):  # another ingest of this tenant held its turn (or a row lock) for the whole wait: not a failure of the job, queue it again
            log.warning("backfill deferred: %s (the tenant is busy; it is queued again)", type(e).__name__)
            return _requeue_busy_job(tenant_id, job_id)
        log.error("backfill failed: %s", type(e).__name__, exc_info=True)
        return _fail_job(tenant_id, job_id, _failure_category(e))


def _run_backfill(tenant_id: str, job_id: str, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    with tenant_session(tenant_id) as db:
        job = db.execute(select(ConnectorJobRow).where(ConnectorJobRow.tenant_id == tenant_id, ConnectorJobRow.id == job_id).with_for_update()).scalar_one_or_none()
        if job is None or job.status != "queued":
            return {"skipped": "not_queued"}
        job.status, job.started_at = "running", now
        row = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.id == job.connector_id)).scalar_one_or_none()
        if row is None or row.type not in PULL_TYPES:
            job.status, job.error_category, job.finished_at = "failed", "connector_missing", now
            return {"job_id": job_id, "status": "failed"}
        ctype, config, secret = row.type, dict(row.config or {}), secret_store.get(db, tenant_id, row.secret_ref)
        window = (job.window_from, job.window_to)
        cid = row.id
    cfg = polling.settings_from(config)
    cfg.max_pages = max(cfg.max_pages, 100)  # a backfill may be big; still bounded
    outcome = PollOutcome()
    try:
        source = polling.source_for(ctype, config, secret)
        outcome = polling.poll(source, _client(config, cfg.timeout_s), Cursor(), now, cfg, window=window)
    except SourceError as e:
        outcome.error = e
    rid = new_id("req")
    with tenant_session(tenant_id) as db:
        job = db.execute(select(ConnectorJobRow).where(ConnectorJobRow.tenant_id == tenant_id, ConnectorJobRow.id == job_id).with_for_update()).scalar_one()
        row = db.execute(select(ConnectorRow).where(ConnectorRow.tenant_id == tenant_id, ConnectorRow.id == cid)).scalar_one()
        totals = _ingest(db, tenant_id, row, outcome.docs, f"backfill:{job_id}", rid) if outcome.docs else {"accepted": 0, "duplicates": 0, "rejected": 0}
        if outcome.rejects:
            _dead_letter(db, tenant_id, row, outcome, now)
        busy = int((job.progress or {}).get("busy_retries", 0))  # kept: how many times this job was deferred before it ran
        job.progress = {"pages": outcome.pages, "fetched": len(outcome.docs), "unusable": len(outcome.rejects), **totals, "complete": outcome.caught_up, **({"busy_retries": busy} if busy else {})}
        job.finished_at = utcnow()
        if outcome.error is not None:
            job.status, job.error_category = "failed", outcome.error.category
        elif not outcome.caught_up:
            job.status, job.error_category = "failed", "window_too_large"  # stopped at the page cap: narrow the window (or run it in slices)
        else:
            job.status = "succeeded"
        audit.record(db, tenant_id=tenant_id, actor=f"connector:{cid}", action="connector.backfill_finished", resource=f"connector_job:{job_id}",
                     correlation_id=rid, result="success" if job.status == "succeeded" else "failure",
                     details={"status": job.status, "error": job.error_category, **job.progress})
        return {"job_id": job_id, "status": job.status, **job.progress}


def test_live(connector_type: str, config: dict[str, Any], secret: str | None) -> tuple[bool, list[str]]:
    """The real connection test for pull connectors (credentials, read permission, a sample query). Sanitized diagnostics only."""
    cfg = polling.settings_from(config)
    try:
        source = polling.source_for(connector_type, config, secret)
        if not config.get("base_url"):
            return False, ["Missing required setting 'base_url'."]
        return polling.test_connection(source, _client(config, cfg.timeout_s), cfg)
    except SourceError as e:
        return False, [f"Configuration problem: {e.detail or e.category}."]


_ = (UTC,)
