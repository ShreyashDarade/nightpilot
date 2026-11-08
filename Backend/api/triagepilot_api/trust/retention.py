"""Retention: how long each class of data is kept, and the job that enforces it (audited, per-class results, retryable).

* Classes and what "delete" means here:
  - ``raw_events``: the original payload (the blob) is removed and the row keeps its metadata and SHA-256 (a tombstone: ``retention_class='expired'``), so the hash trail
    survives and the raw view answers 410 instead of lying. A blob shared by a still-live row is not touched.
  - ``normalized_events``: events older than the limit whose alert is CLOSED (open work never loses its events). Evidence keeps its own copy of what it cited.
  - ``embeddings``: nothing is stored per tenant today; reported as such, never silently.
  - ``model_traces``: the step-by-step trace of finished investigation runs older than the limit (the verdict/result stays).
  - ``cases``: CLOSED cases older than the limit with their timeline and links.
  - ``exports``: finished export packages (files removed, the record stays as ``expired``).
  - ``audit``: NOT deleted here. The audit log is append-only and hash-chained; keeping at least the configured days is enforced by shipping it to an external sink / archive
    (``/v1/admin/audit-sink``). The minimum is 365 days.
* A run never deletes more than ``BATCH`` rows of a class per transaction, so one run cannot hold locks for long; a class that fails leaves the others done and the run
  ``failed``; ``retry`` re-runs only the failed classes.
"""

from __future__ import annotations

import logging
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import (
    AlertRow,
    CaseAlertRow,
    CaseEventRow,
    CaseRow,
    DataExportRow,
    InvestigationRunRow,
    NormalizedEventRow,
    RawEventRow,
    RetentionPolicyRow,
    RetentionRunRow,
    TenantRow,
)
from triagepilot_api.detection.search_index import searcher
from triagepilot_api.trust import audit

log = logging.getLogger("triagepilot.retention")

CLASSES = ("raw_events", "normalized_events", "embeddings", "model_traces", "cases", "audit", "exports")
DEFAULTS: dict[str, int] = {"raw_events": 30, "normalized_events": 90, "embeddings": 90, "model_traces": 30, "cases": 730, "audit": 2555, "exports": 14}
MIN_DAYS, MAX_DAYS, MIN_AUDIT_DAYS = 1, 3650, 365
BATCH = 500


class RetentionError(Exception):
    def __init__(self, category: str):
        super().__init__(category)
        self.category = category


def effective_days(db: Session, tenant_id: str) -> dict[str, int]:
    row = db.get(RetentionPolicyRow, tenant_id)
    return {**DEFAULTS, **{k: int(v) for k, v in (row.days if row else {}).items() if k in DEFAULTS}}


def validate_days(days: dict[str, Any]) -> dict[str, int]:
    from triagepilot_api.core.errors import ApiError

    unknown = sorted(set(days) - set(CLASSES))
    if unknown:
        raise ApiError("VALIDATION_ERROR", f"unknown data class(es): {', '.join(unknown)}", [{"classes": list(CLASSES)}])
    out: dict[str, int] = {}
    for k, v in days.items():
        if isinstance(v, bool) or not isinstance(v, int) or not MIN_DAYS <= v <= MAX_DAYS:
            raise ApiError("VALIDATION_ERROR", f"days.{k} must be a whole number of days between {MIN_DAYS} and {MAX_DAYS}", [{"field": f"days.{k}"}])
        if k == "audit" and v < MIN_AUDIT_DAYS:
            raise ApiError("VALIDATION_ERROR", f"Audit records must be kept for at least {MIN_AUDIT_DAYS} days", [{"field": "days.audit"}])
        out[k] = v
    return out


# ------------------------------------------------------------------ per class


def _raw_events(db: Session, tenant_id: str, cutoff: datetime) -> dict[str, Any]:
    from triagepilot_api.core.runtime_services import blobs

    store = blobs()
    expired = removed = 0
    while True:
        rows = list(db.execute(select(RawEventRow).where(RawEventRow.tenant_id == tenant_id, RawEventRow.received_at < cutoff, RawEventRow.retention_class != "expired")
                               .order_by(RawEventRow.received_at).limit(BATCH)).scalars())
        if not rows:
            break
        refs = {r.payload_ref for r in rows if r.payload_ref and r.payload_ref.startswith("blob://")}
        still_live = set(db.execute(select(RawEventRow.payload_ref).where(RawEventRow.tenant_id == tenant_id, RawEventRow.payload_ref.in_(refs), RawEventRow.retention_class != "expired",
                                                                         RawEventRow.id.not_in([r.id for r in rows]))).scalars()) if refs else set()
        for ref in refs - still_live:
            try:
                removed += int(bool(getattr(store, "delete", lambda _r: False)(ref)))
            except OSError:
                raise RetentionError("blob_delete_failed") from None
        for r in rows:
            r.payload_ref, r.retention_class = "expired", "expired"
        expired += len(rows)
        db.commit()
    return {"deleted": expired, "blobs_removed": removed}


def _normalized_events(db: Session, tenant_id: str, cutoff: datetime) -> dict[str, Any]:
    total = 0
    while True:
        ids = list(db.execute(select(NormalizedEventRow.id).join(AlertRow, AlertRow.id == NormalizedEventRow.alert_id)
                              .where(NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.event_time < cutoff, AlertRow.status == "closed").limit(BATCH)).scalars())
        if not ids:
            break
        db.execute(delete(NormalizedEventRow).where(NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.id.in_(ids)))
        total += len(ids)
        db.commit()
        searcher().remove(tenant_id, "event", ids)  # the search backend forgets them too (a failure is queued and retried by the background loop, never lost)
    return {"deleted": total}


def _model_traces(db: Session, tenant_id: str, cutoff: datetime) -> dict[str, Any]:
    n = 0
    for r in db.execute(select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.created_at < cutoff,
                                                          InvestigationRunRow.status.in_(["completed", "failed", "cancelled"]))).scalars():
        if r.steps:
            r.steps = []
            n += 1
            if n % BATCH == 0:
                db.commit()
    db.commit()
    return {"deleted": n, "note": "step-by-step traces cleared; verdicts and results are kept"}


def _cases(db: Session, tenant_id: str, cutoff: datetime) -> dict[str, Any]:
    total = 0
    while True:
        ids = list(db.execute(select(CaseRow.id).where(CaseRow.tenant_id == tenant_id, CaseRow.status == "closed", CaseRow.updated_at < cutoff).limit(100)).scalars())
        if not ids:
            break
        if db.get_bind().dialect.name == "postgresql":  # the case timeline is append-only for the app role: only this definer function may remove a closed, expired case
            for cid in ids:
                db.execute(text("SELECT tp_purge_closed_case(:c, :cut)"), {"c": cid, "cut": cutoff})
        else:
            for model in (CaseEventRow, CaseAlertRow):
                db.execute(delete(model).where(model.tenant_id == tenant_id, model.case_id.in_(ids)))
            db.execute(delete(CaseRow).where(CaseRow.tenant_id == tenant_id, CaseRow.id.in_(ids)))
        total += len(ids)
        db.commit()
    return {"deleted": total}


def _exports(db: Session, tenant_id: str, cutoff: datetime) -> dict[str, Any]:
    n = 0
    for e in db.execute(select(DataExportRow).where(DataExportRow.tenant_id == tenant_id, DataExportRow.created_at < cutoff, DataExportRow.status != "expired")).scalars():
        shutil.rmtree(export_dir(tenant_id, e.id), ignore_errors=True)
        e.status, e.files, e.progress = "expired", [], 100
        n += 1
    db.commit()
    return {"deleted": n}


def export_dir(tenant_id: str, export_id: str) -> Path:
    return Path(get_settings().blob_dir) / "exports" / tenant_id / export_id


HANDLERS = {"raw_events": _raw_events, "normalized_events": _normalized_events, "model_traces": _model_traces, "cases": _cases, "exports": _exports}


def run_classes(db: Session, tenant_id: str, days: dict[str, int], classes: list[str], now: datetime) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for c in classes:
        if c == "audit":
            results[c] = {"deleted": 0, "skipped": True, "note": f"append-only: keep >= {days[c]} days by archiving to the audit sink"}
        elif c == "embeddings":
            results[c] = {"deleted": 0, "skipped": True, "not_applicable": True,
                          "note": "N/A: this build stores no embeddings (retrieval embeds on the fly and keeps nothing); a schema test fails the day a vector column appears, so a purge cannot be forgotten"}
        else:
            try:
                results[c] = HANDLERS[c](db, tenant_id, now - timedelta(days=days[c]))
            except RetentionError as e:
                db.rollback()
                results[c] = {"error": e.category}
            except Exception:  # noqa: BLE001 - a class failing must not stop the rest; the category is stored, the detail is logged
                db.rollback()
                log.error("retention class %s failed", c, exc_info=True)
                results[c] = {"error": "unexpected"}
    return results


def purge_derived(tenant_id: str, results: dict[str, Any]) -> dict[str, Any]:
    """FR-016: what was derived from the removed data goes too. Cached reads of this tenant are dropped (so no answer computed from deleted rows is served again) and the search
    index's pending deletions are reported: a delete the index could not take is queued and retried by the background loop (``searcher().run_due``), never forgotten."""
    from triagepilot_api.core import latency as perf

    deleted_any = any(isinstance(v, dict) and (v.get("deleted") or 0) > 0 for v in results.values())
    out: dict[str, Any] = {"read_cache_entries_dropped": perf.purge_tenant(tenant_id) if deleted_any else 0}
    s = searcher()
    if not s.inline:
        out["search_index"] = {"backend": s.backend.name, "pending_deletes_or_writes": s.detail()["pending_writes"], "state": s.state()}
    return out


def execute(tenant_id: str, run_id: str, now: datetime | None = None) -> str:
    """Run one queued retention run to completion. Returns its final status."""
    now = now or utcnow()
    with tenant_session(tenant_id) as db:
        run = db.execute(select(RetentionRunRow).where(RetentionRunRow.tenant_id == tenant_id, RetentionRunRow.id == run_id).with_for_update()).scalar_one_or_none()
        if run is None or run.status != "queued":
            return run.status if run else "missing"
        run.status, run.started_at, run.attempts = "running", now, run.attempts + 1
        classes = list((run.results or {}).get("_only") or CLASSES)
        days = effective_days(db, tenant_id)
    with tenant_session(tenant_id) as db:
        results = run_classes(db, tenant_id, days, classes, now)
    results["_derived"] = purge_derived(tenant_id, results)
    failed = sorted(c for c, v in results.items() if "error" in v)
    with tenant_session(tenant_id) as db:
        run = db.execute(select(RetentionRunRow).where(RetentionRunRow.tenant_id == tenant_id, RetentionRunRow.id == run_id).with_for_update()).scalar_one()
        run.results, run.status, run.finished_at = results, "failed" if failed else "succeeded", utcnow()
        run.error_category = ",".join(failed)[:48] if failed else None
        audit.record(db, tenant_id=tenant_id, actor=run.created_by, action="retention.run", resource=f"retention_run:{run_id}", correlation_id=new_id("req"),
                     result="failure" if failed else "success",
                     details={"trigger": run.trigger, "retry_of": run.retry_of, "deleted": {c: v.get("deleted", 0) for c, v in results.items()}, "failed": failed})
        return run.status


def queue_run(db: Session, tenant_id: str, *, trigger: str, actor: str, only: list[str] | None = None, retry_of: str | None = None) -> RetentionRunRow:
    run = RetentionRunRow(id=new_id("ret"), tenant_id=tenant_id, trigger=trigger, status="queued", results={"_only": only} if only else {}, retry_of=retry_of, created_by=actor,
                          created_at=utcnow(), attempts=0)
    db.add(run)
    db.flush()
    return run


def sweep_all(now: datetime | None = None, *, tenant_ids: list[str] | None = None) -> int:
    """Leader loop: at most one scheduled run per tenant per day (and any queued manual run that nobody picked up)."""
    now = now or utcnow()
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in tenant_ids]
    n = 0
    for tid in tenants:
        try:
            with tenant_session(tid) as db:
                queued = list(db.execute(select(RetentionRunRow.id).where(RetentionRunRow.tenant_id == tid, RetentionRunRow.status == "queued")).scalars())
                last = db.execute(select(RetentionRunRow.created_at).where(RetentionRunRow.tenant_id == tid, RetentionRunRow.trigger == "schedule")
                                  .order_by(RetentionRunRow.created_at.desc()).limit(1)).scalar_one_or_none()
                if last is None or now - last >= timedelta(hours=24):
                    queued.append(queue_run(db, tid, trigger="schedule", actor="system:retention").id)
            for rid in queued:
                execute(tid, rid, now)
                n += 1
        except Exception:  # noqa: BLE001
            log.error("retention sweep failed for a tenant", exc_info=True)
    return n
