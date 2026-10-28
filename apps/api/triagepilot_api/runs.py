"""Investigation run lifecycle: create (202), dispatch to a background worker, persist, cancel.

Model calls never run inside a request transaction: the request only inserts a ``queued`` row; the
dispatcher (a background task) uses short tenant-scoped sessions and keeps none open while the
workflow runs. The workflow only ever sees :class:`ScopedEvidenceTools` and a per-run token.
"""

from __future__ import annotations

import logging
import os
import threading
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session
from tp_authz import issue_run_token
from tp_telemetry import new_id, utcnow
from triagepilot_schemas import RunContext, RunStatus, RunStep

from . import ai_plane, audit
from .config import get_settings, run_token_secret
from .db.base import tenant_session
from .db.models import AlertRow, InvestigationRunRow
from .evidence_tools import EvidenceService, ScopedEvidenceTools
from .pipeline import Enrichment

log = logging.getLogger("triagepilot.runs")

ALLOWED_TOOLS = ["get_alert_events", "search_events", "get_asset_context", "lookup_intel", "search_knowledge", "get_evidence"]
TERMINAL = {"completed", "degraded", "needs_review", "failed", "cancelled", "timed_out"}
TEMPLATES = {"default_triage", "identity_compromise", "malware_execution", "phishing"}
MAX_COST_USD = 0.50
MAX_STEPS = 12


def model_policy() -> str:
    return os.environ.get("TP_MODEL_POLICY", "deterministic")


def create_run(db: Session, *, tenant_id: str, alert: AlertRow, user_id: str, template: str, correlation_id: str,
               source_ip: str | None) -> InvestigationRunRow:
    now = utcnow()
    run = InvestigationRunRow(
        id=new_id("run"), tenant_id=tenant_id, alert_id=alert.id, status="queued", template=template,
        requested_by=user_id, model_policy=model_policy(), budget={
            "max_steps": MAX_STEPS, "max_cost_usd": MAX_COST_USD, "deadline_s": get_settings().run_deadline_s},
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
        details={"alert_id": alert.id, "template": template, "model_policy": run.model_policy},
    )
    return run


def request_cancel(db: Session, run: InvestigationRunRow) -> None:
    """Server-side cancel: flips the flag the tools check, so no new tool call can start (FR-008)."""
    if run.status in TERMINAL:
        return
    run.cancel_requested = True
    run.status = "cancelled"
    run.finished_at = utcnow()


def _persist_step(tenant_id: str, run_id: str, step: RunStep) -> None:
    with tenant_session(tenant_id) as db:
        run = db.get(InvestigationRunRow, run_id)
        if run is None or run.tenant_id != tenant_id:
            return
        steps = [s for s in run.steps if s.get("index") != step.index]
        steps.append(step.model_dump(mode="json"))
        run.steps = sorted(steps, key=lambda s: s["index"])


def _is_cancelled(tenant_id: str, run_id: str) -> bool:
    with tenant_session(tenant_id) as db:
        run = db.get(InvestigationRunRow, run_id)
        return run is None or run.tenant_id != tenant_id or run.cancel_requested or run.status in TERMINAL


def dispatch_run(run_id: str, tenant_id: str, enrich: Enrichment | None = None) -> None:
    """Execute one run to completion. Never raises (failures are recorded on the run)."""
    settings = get_settings()
    try:
        with tenant_session(tenant_id) as db:
            run = db.execute(
                select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.id == run_id)
            ).scalar_one_or_none()
            if run is None or run.status != "queued":
                return
            run.status = "running"
            run.started_at = utcnow()
            ctx = RunContext(
                run_id=run.id, tenant_id=tenant_id, alert_id=run.alert_id, requested_by=run.requested_by,
                template=run.template, allowed_tools=list(ALLOWED_TOOLS), model_policy=run.model_policy,
                max_steps=MAX_STEPS, max_cost_usd=MAX_COST_USD, deadline_s=settings.run_deadline_s,
                correlation_id=run.correlation_id,
            )
        enrich = enrich or Enrichment.default()
        token = issue_run_token(
            secret=run_token_secret(), run_id=run_id, tenant_id=tenant_id, alert_id=ctx.alert_id, deadline_s=ctx.deadline_s
        )
        tools = ScopedEvidenceTools(EvidenceService(tenant_id, run_id, ctx.alert_id, enrich), token)
        investigate, _name = ai_plane.get_investigator()

        holder: dict[str, Any] = {}

        def work() -> None:
            try:
                holder["outcome"] = investigate(
                    ctx, tools,
                    on_step=lambda s: _persist_step(tenant_id, run_id, s),
                    is_cancelled=lambda: _is_cancelled(tenant_id, run_id),
                )
            except Exception as exc:  # noqa: BLE001 - recorded, never leaked
                log.error("investigation crashed run=%s type=%s", run_id, type(exc).__name__, exc_info=True)
                holder["error"] = f"investigation failed ({type(exc).__name__})"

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
            run.prompt_version, run.retrieval_version = outcome.prompt_version, outcome.retrieval_version
            for sec in outcome.security_events[:50]:  # redaction counts, dropped foreign evidence, injection flags...
                audit.record(
                    db, tenant_id=tenant_id, actor=f"run:{run_id}", action="investigation.security_event",
                    resource=f"run:{run_id}", correlation_id=run.correlation_id,
                    result="denied" if "denied" in str(sec.get("type", "")) else "success", details=_safe_event(sec),
                )
            run.usage = [u.model_dump(mode="json") for u in outcome.usage]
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
    from tp_telemetry import redact

    return redact({k: v for k, v in sec.items() if k != "raw_model_output"})


_ = timedelta
