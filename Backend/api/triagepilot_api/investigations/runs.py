"""Investigation run lifecycle: create (202), dispatch to a background worker, persist, cancel.

Model calls never run inside a request transaction: the request only inserts a ``queued`` row; the
dispatcher (a background task) uses short tenant-scoped sessions and keeps none open while the
workflow runs. The workflow only ever sees :class:`ScopedEvidenceTools` and a per-run token.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

import triagepilot.investigations
from triagepilot.authz import issue_run_token
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.core import otel
from triagepilot_api.core.config import get_settings, run_token_secret
from triagepilot_api.core.errors import ApiError
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import AlertRow, InvestigationRunRow
from triagepilot_api.intake.pipeline import Enrichment
from triagepilot_api.investigations import ai_plane, ai_service
from triagepilot_api.investigations.evidence_tools import EvidenceService, ScopedEvidenceTools
from triagepilot_api.investigations.kill_switch import assert_runs_allowed, engaged_for
from triagepilot_api.investigations.run_executor import RunExecutor
from triagepilot_api.trust import audit
from triagepilot_schemas import RunContext, RunStatus, RunStep

log = logging.getLogger("triagepilot.runs")

ALLOWED_TOOLS = ["get_alert_events", "search_events", "get_asset_context", "lookup_intel", "search_knowledge", "get_evidence"]
TERMINAL = {"completed", "degraded", "needs_review", "failed", "cancelled", "timed_out"}
TEMPLATES = set(triagepilot.investigations.TEMPLATE_NAMES)
MAX_STEPS = 12


# ---------------------------------------------------------------- executor: the request path only enqueues

_executor: RunExecutor | None = None
_executor_lock = threading.Lock()


def executor() -> RunExecutor:
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = RunExecutor(traced_dispatch, get_settings().max_concurrent_runs)
        return _executor


def traced_dispatch(run_id: str, tenant_id: str) -> None:
    with otel.span("investigation.run", run_id=run_id, tenant_id=tenant_id):  # ids only
        dispatch_run(run_id, tenant_id)


def submit(run_id: str, tenant_id: str) -> None:
    """Called after the request transaction committed. Never blocks on a run (pool mode); inline in sync/test mode."""
    if get_settings().run_executor == "sync":
        traced_dispatch(run_id, tenant_id)
    elif not executor().submit(tenant_id, run_id):
        log.warning("run left queued (shutting down) run=%s", run_id)  # recover() re-enqueues it on the next start


def executor_stats() -> dict[str, int]:
    return executor().stats() if _executor is not None else {"running": 0, "queued": 0, "capacity": get_settings().max_concurrent_runs}


def shutdown_executor(drain_s: float | None = None) -> dict[str, int]:
    global _executor
    with _executor_lock:
        ex, _executor = _executor, None
    return ex.shutdown(get_settings().run_drain_s if drain_s is None else drain_s) if ex is not None else {}


def recover() -> dict[str, int]:
    """On start: re-enqueue runs left ``queued`` by a previous process; fail ``running`` runs that outlived any possible deadline
    (their process died). Another live process's recent runs are left alone, and the dispatcher's guarded claim makes a double
    enqueue harmless."""
    from triagepilot_api.db.base import system_session
    from triagepilot_api.db.models import TenantRow

    stats = {"requeued": 0, "failed": 0}
    if get_settings().run_executor == "sync":
        return stats
    grace = timedelta(seconds=get_settings().run_deadline_s + 60)
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id)).scalars())
    for tid in tenants:
        with tenant_session(tid) as db:
            rows = db.execute(select(InvestigationRunRow).where(
                InvestigationRunRow.tenant_id == tid, InvestigationRunRow.status.in_(["queued", "running"]))
                .order_by(InvestigationRunRow.created_at)).scalars().all()
            for r in rows:
                if r.status == "queued":
                    executor().submit(tid, r.id)
                    stats["requeued"] += 1
                elif r.started_at is not None and utcnow() - r.started_at > grace:
                    r.status, r.error, r.finished_at = "failed", "interrupted by a server restart", utcnow()
                    stats["failed"] += 1
    return stats


def create_run(db: Session, *, tenant_id: str, alert: AlertRow, user_id: str, template: str, correlation_id: str,
               source_ip: str | None) -> InvestigationRunRow:
    assert_runs_allowed(db, tenant_id)  # operator kill switch (platform-wide or this tenant)
    active = db.execute(select(func.count()).select_from(InvestigationRunRow).where(
        InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.status.in_(["queued", "running"]))).scalar_one()
    if active >= get_settings().max_active_runs_per_tenant:
        raise ApiError("RATE_LIMITED", "too many investigations are queued or running for this tenant; try again shortly")
    now = utcnow()
    sel = ai_service.selection_for(db, tenant_id, "investigation")  # key presence only: nothing is decrypted on the request path
    run = InvestigationRunRow(
        id=new_id("run"), tenant_id=tenant_id, alert_id=alert.id, status="queued", template=template,
        requested_by=user_id, model_policy=ai_service.policy_for(sel), ai_selection=sel, budget={
            "max_steps": MAX_STEPS, "max_cost_usd": sel["max_cost_usd"], "deadline_s": get_settings().run_deadline_s},
        steps=[], usage=[], correlation_id=correlation_id, created_at=now,
    )
    db.add(run)
    if alert.status == "new":
        alert.status = "triaging"
        alert.updated_at = now
    db.flush()
    audit.record(
        db, tenant_id=tenant_id, actor=user_id, action="investigation.start", resource=f"run:{run.id}",
        correlation_id=correlation_id, source_ip=source_ip,
        details={"alert_id": alert.id, "template": template, "model_policy": run.model_policy,
                 "provider": sel["provider"], "model": sel["model"], "settings_version": sel["settings_version"],
                 "fallback_reason": sel["reason"] or None},
    )
    return run


def request_cancel(db: Session, run: InvestigationRunRow) -> None:
    """Server-side cancel: flips the flag the tools check, so no new tool call can start (FR-008)."""
    if run.status in TERMINAL:
        return
    run.cancel_requested = True
    run.status = "cancelled"
    run.finished_at = utcnow()


def _write_steps(tenant_id: str, run_id: str, steps: dict[int, dict[str, Any]]) -> None:
    with tenant_session(tenant_id) as db:
        run = db.get(InvestigationRunRow, run_id)
        if run is None or run.tenant_id != tenant_id:
            return
        merged = {s["index"]: s for s in run.steps}
        merged.update(steps)
        run.steps = [merged[i] for i in sorted(merged)]


class StepWriter:
    """Coalesces step progress into few, short write transactions.

    Steps are kept in memory and flushed at most every ``interval_s`` (and always on :meth:`close`), instead of one write
    transaction per step. Live progress (the SSE stream polls every 0.4 s) lags by at most ``interval_s``; the final steps
    are written by ``_finalize`` regardless. On SQLite, where writers serialize, this is what keeps request writes from
    queueing behind a run's progress updates.
    """

    def __init__(self, tenant_id: str, run_id: str, interval_s: float = 0.6):
        self.tenant_id, self.run_id, self.interval_s = tenant_id, run_id, interval_s
        self._pending: dict[int, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._last = 0.0
        self._timer: threading.Timer | None = None
        self._closed = False

    def add(self, step: RunStep) -> None:
        with self._lock:
            if self._closed:
                return
            self._pending[step.index] = step.model_dump(mode="json")
            due = time.monotonic() - self._last >= self.interval_s
            if not due and self._timer is None:  # make sure a lone step is not stuck behind a long model call
                self._timer = threading.Timer(self.interval_s, self.flush)
                self._timer.daemon = True
                self._timer.start()
        if due:
            self.flush()

    def flush(self) -> None:
        with self._lock:
            batch, self._pending = self._pending, {}
            timer, self._timer = self._timer, None
            self._last = time.monotonic()
        if timer is not None:
            timer.cancel()
        if batch:
            try:
                _write_steps(self.tenant_id, self.run_id, batch)
            except Exception:  # noqa: BLE001 - progress is best effort; _finalize writes the authoritative steps
                log.warning("step progress write failed run=%s", self.run_id, exc_info=True)

    def close(self) -> None:
        with self._lock:
            self._closed = True
        self.flush()


def _persist_step(tenant_id: str, run_id: str, step: RunStep) -> None:  # kept for the remote-worker stream
    _write_steps(tenant_id, run_id, {step.index: step.model_dump(mode="json")})


def _is_cancelled(tenant_id: str, run_id: str) -> bool:
    with tenant_session(tenant_id, read_only=True) as db:
        run = db.get(InvestigationRunRow, run_id)
        return run is None or run.tenant_id != tenant_id or run.cancel_requested or run.status in TERMINAL


def dispatch_run(run_id: str, tenant_id: str, enrich: Enrichment | None = None) -> None:
    """Execute one run to completion. Never raises (failures are recorded on the run)."""
    settings = get_settings()
    try:
        with tenant_session(tenant_id, read_only=True) as db:  # checks and reads first: no writer lock held while we prepare
            run = db.execute(
                select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.id == run_id)
            ).scalar_one_or_none()
            if run is None or run.status != "queued":
                return
            engaged = engaged_for(db, tenant_id) is not None
            run_id_, alert_id_, requested_by_, template_, corr_ = run.id, run.alert_id, run.requested_by, run.template, run.correlation_id
        if engaged:  # engaged between accept and start: never begin the run
            with tenant_session(tenant_id) as db:
                r0 = db.get(InvestigationRunRow, run_id)
                if r0 is not None and r0.tenant_id == tenant_id and r0.status == "queued":
                    request_cancel(db, r0)
            return
        # the tenant's settings are read when the run starts (not when it was queued): the key is decrypted here, in this
        # process, handed to this run's gateway, and referenced nowhere else
        gw = None if settings.worker_url else ai_service.gateway_for(tenant_id, "investigation")
        sel = ai_service.selection_for_run(tenant_id, "investigation", gw)
        ctx = RunContext(
            run_id=run_id_, tenant_id=tenant_id, alert_id=alert_id_, requested_by=requested_by_, template=template_,
            allowed_tools=list(ALLOWED_TOOLS), model_policy=ai_service.policy_for(sel), max_steps=MAX_STEPS,
            max_cost_usd=sel["max_cost_usd"], deadline_s=settings.run_deadline_s, correlation_id=corr_,
        )
        with tenant_session(tenant_id) as db:  # ONE short write: running + started_at + what the run will really use
            r2 = db.execute(
                select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.id == run_id)
                .with_for_update()  # the claim: two processes (or a double enqueue) cannot both start the same run
            ).scalar_one_or_none()
            if r2 is None or r2.status != "queued":  # cancelled while we prepared
                return
            r2.status, r2.started_at = "running", utcnow()
            r2.ai_selection, r2.model_policy = sel, ctx.model_policy
        enrich = enrich or Enrichment.default()
        token = issue_run_token(
            secret=run_token_secret(), run_id=run_id, tenant_id=tenant_id, alert_id=ctx.alert_id, deadline_s=ctx.deadline_s
        )
        if settings.worker_url:  # contained worker container: it gets ctx + token only, never DB access
            outcome, err, timed_out = _run_remote(settings.worker_url, ctx, token, tenant_id, run_id,
                                                  ai_service.worker_model_config(tenant_id, "investigation"))
            _finalize(tenant_id, run_id, outcome, err, timed_out)
            return
        tools = ScopedEvidenceTools(EvidenceService(tenant_id, run_id, ctx.alert_id, enrich), token)
        investigate, _name = ai_plane.get_investigator()

        holder: dict[str, Any] = {}

        writer = StepWriter(tenant_id, run_id)

        def work() -> None:
            try:
                holder["outcome"] = investigate(
                    ctx, tools, on_step=writer.add, is_cancelled=lambda: _is_cancelled(tenant_id, run_id), gateway=gw,
                )
            except Exception as exc:  # noqa: BLE001 - recorded, never leaked
                log.error("investigation crashed run=%s type=%s", run_id, type(exc).__name__, exc_info=True)
                holder["error"] = f"investigation failed ({type(exc).__name__})"
            finally:
                writer.close()  # stop the timer; _finalize writes the authoritative steps

        t = threading.Thread(target=work, name=f"run-{run_id}", daemon=True)
        t.start()
        t.join(timeout=ctx.deadline_s + 5)
        timed_out = t.is_alive()
        _finalize(tenant_id, run_id, holder.get("outcome"), holder.get("error"), timed_out)
    except Exception:  # noqa: BLE001
        log.error("dispatch failed run=%s", run_id, exc_info=True)
        try:
            _finalize(tenant_id, run_id, None, "dispatch failed", False)
        except Exception:  # noqa: BLE001
            pass


def _run_remote(worker_url: str, ctx: RunContext, token: str, tenant_id: str, run_id: str,
                ai: dict[str, Any] | None = None) -> tuple[ai_plane.Outcome | None, str | None, bool]:
    """Call the isolated worker; persist steps as they stream; treat everything it returns as untrusted input."""
    import json

    import httpx

    from triagepilot_schemas import InvestigationResult, ModelUsage

    api_base = os.environ.get("TP_API_BASE", "http://api:8000")
    deadline = time.monotonic() + ctx.deadline_s + 5
    outcome: ai_plane.Outcome | None = None
    try:
        with httpx.Client(timeout=httpx.Timeout(10.0, read=ctx.deadline_s + 5.0)) as client:
            with client.stream("POST", worker_url.rstrip("/") + "/run",
                               json={"context": ctx.model_dump(mode="json"), "token": token, "api_base": api_base, "ai": ai}) as resp:
                resp.raise_for_status()
                for line in resp.iter_lines():
                    if time.monotonic() > deadline:
                        return None, None, True
                    if not line.strip():
                        continue
                    msg = json.loads(line)
                    if msg.get("type") == "step":
                        _persist_step(tenant_id, run_id, RunStep(**msg["step"]))
                    elif msg.get("type") == "outcome":
                        o = msg["outcome"]
                        outcome = ai_plane.Outcome(
                            result=InvestigationResult(**o["result"]) if o.get("result") else None,
                            status=RunStatus(o["status"]),
                            steps=[RunStep(**s) for s in o.get("steps", [])],
                            usage=[ModelUsage(**u) for u in o.get("usage", [])],
                            prompt_version=str(o.get("prompt_version", ""))[:64], retrieval_version=str(o.get("retrieval_version", ""))[:64],
                            error=o.get("error"), security_events=list(o.get("security_events", []))[:50],
                            cost_complete=bool(o.get("cost_complete", True)),
                        )
    except httpx.TimeoutException:
        return None, None, True
    except Exception as exc:  # noqa: BLE001 - malformed/hostile worker output is a controlled failure
        log.error("remote worker failure run=%s type=%s", run_id, type(exc).__name__)
        return None, f"worker failure ({type(exc).__name__})", False
    return outcome, None if outcome else "worker returned no outcome", False


def _verify_citations(db: Session, tenant_id: str, run_id: str, outcome: ai_plane.Outcome) -> list[str]:
    """API-side trust boundary: every cited evidence id must be in THIS run's evidence set."""
    from triagepilot_api.db.models import RunEvidenceRow

    if outcome.result is None:
        return []
    allowed = set(db.execute(select(RunEvidenceRow.evidence_id).where(
        RunEvidenceRow.tenant_id == tenant_id, RunEvidenceRow.run_id == run_id)).scalars())
    cited = {i for c in outcome.result.claims for i in c.evidence_ids} | {
        i for a in outcome.result.proposed_actions for i in a.evidence_ids}
    return sorted(cited - allowed)


def _finalize(tenant_id: str, run_id: str, outcome: ai_plane.Outcome | None, error: str | None, timed_out: bool) -> None:
    with tenant_session(tenant_id) as db:
        run = db.execute(
            select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.id == run_id)
        ).scalar_one_or_none()
        if run is None:
            return
        if run.status == "cancelled":  # cancel wins; keep what was recorded, no result is published
            audit.record(db, tenant_id=tenant_id, actor="system:worker", action="investigation.finish",
                         resource=f"run:{run_id}", correlation_id=run.correlation_id, details={"status": "cancelled"})
            return
        now = utcnow()
        if timed_out:
            run.status, run.error = "timed_out", "run exceeded its deadline"
        elif outcome is None:
            run.status, run.error = "failed", error or "investigation failed"
        else:
            run.status = RunStatus(outcome.status).value
            run.error = outcome.error
            foreign = _verify_citations(db, tenant_id, run_id, outcome)
            if foreign:  # never publish citations the run did not retrieve (FR-009); downgrade to human review
                run.status = "needs_review"
                outcome.security_events.append({"type": "foreign_citation_dropped", "count": len(foreign)})
            run.prompt_version, run.retrieval_version = outcome.prompt_version, outcome.retrieval_version
            for sec in outcome.security_events[:50]:  # redaction counts, dropped foreign evidence, injection flags...
                audit.record(
                    db, tenant_id=tenant_id, actor=f"run:{run_id}", action="investigation.security_event",
                    resource=f"run:{run_id}", correlation_id=run.correlation_id,
                    result="denied" if "denied" in str(sec.get("type", "")) else "success", details=_safe_event(sec),
                )
            run.usage = [u.model_dump(mode="json") for u in outcome.usage]
            sel = dict(run.ai_selection or {})
            run.ai_selection = ai_service.selection_with_usage(sel, list(outcome.usage), extra_incomplete=not outcome.cost_complete)
            ai_service.record_usage(db, tenant_id, "investigation", outcome.usage, ref=run_id, settings_version=sel.get("settings_version"))
            if outcome.steps:
                run.steps = [s.model_dump(mode="json") for s in outcome.steps]
            if outcome.result is not None and run.status not in {"failed", "cancelled", "timed_out"}:
                run.result = outcome.result.model_dump(mode="json")
                run.verdict = outcome.result.verdict
                run.confidence = outcome.result.confidence
        run.finished_at = now
        audit.record(
            db, tenant_id=tenant_id, actor="system:worker", action="investigation.finish", resource=f"run:{run_id}",
            correlation_id=run.correlation_id,
            details={"status": run.status, "verdict": run.verdict, "duration_s": (now - (run.started_at or now)).total_seconds()},
        )
        alert = db.get(AlertRow, run.alert_id)
        if alert is not None and alert.tenant_id == tenant_id and alert.status == "triaging":
            alert.status = "investigating"
            alert.updated_at = now


def _safe_event(sec: dict[str, Any]) -> dict[str, Any]:
    from triagepilot.telemetry import redact

    return redact({k: v for k, v in sec.items() if k != "raw_model_output"})


_ = timedelta
