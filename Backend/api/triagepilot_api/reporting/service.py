"""Report generation (off the request path), AI summary with API-side verification, exports, schedules."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import logging
from datetime import UTC, datetime, time, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import canonical_json, new_id, utcnow
from triagepilot_api.core import otel
from triagepilot_api.core.serializers import evidence_out
from triagepilot_api.db.base import system_session, tenant_session
from triagepilot_api.db.models import ReportRow, ReportScheduleRow, TenantRow
from triagepilot_api.investigations import ai_plane, ai_service
from triagepilot_api.reporting import calculations as reporting_calc
from triagepilot_api.trust import audit
from triagepilot_api.work import notifications
from triagepilot_schemas import (
    Evidence,
    Report,
    ReportParams,
    ReportSchedule,
    ReportSection,
    ReportSummary,
    SocMetrics,
    VerifierReport,
)

log = logging.getLogger("triagepilot.reports")
WINDOWS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}


# ---------------------------------------------------------------- serialization


def summary_out(r: ReportRow) -> ReportSummary:
    return ReportSummary(id=r.id, tenant_id=r.tenant_id, type=r.type, title=r.title, params=ReportParams(**r.params),  # type: ignore[arg-type]
                         status=r.status, created_by=r.created_by, created_at=r.created_at, schedule_id=r.schedule_id,  # type: ignore[arg-type]
                         content_hash=r.content_hash, ai_selection=r.ai_selection)


def report_out(r: ReportRow) -> Report:
    return Report(
        **summary_out(r).model_dump(), metrics=SocMetrics(**r.metrics) if r.metrics else None,
        sections=[ReportSection(**s) for s in r.sections], ai_summary=r.ai_summary,
        ai_summary_verifier=VerifierReport(**r.ai_summary_verifier) if r.ai_summary_verifier else None,
        narrator_facts=dict(r.narrator_facts or {}), error=r.error,
    )


def schedule_out(s: ReportScheduleRow) -> ReportSchedule:
    return ReportSchedule(id=s.id, tenant_id=s.tenant_id, type=s.type, title=s.title, frequency=s.frequency,  # type: ignore[arg-type]
                          window=s.window, timezone=s.timezone, recipients=list(s.recipients), enabled=s.enabled,  # type: ignore[arg-type]
                          next_run_at=s.next_run_at, last_run_at=s.last_run_at, last_report_id=s.last_report_id, created_by=s.created_by)


def content_hash(r: ReportRow) -> str:
    body = {"type": r.type, "title": r.title, "params": r.params, "metrics": r.metrics, "sections": r.sections, "ai_summary": r.ai_summary,
            "narrator_facts": r.narrator_facts}
    return hashlib.sha256(canonical_json(body).encode()).hexdigest()


# ---------------------------------------------------------------- creation + generation


def default_title(rtype: str, params: ReportParams) -> str:
    label = {"soc_metrics": "SOC metrics", "incident": "Incident report", "executive": "Executive summary"}[rtype]
    return f"{label}: {reporting_calc.day_range_label(params.window_from, params.window_to, params.timezone)}"


def create_report_row(db: Session, *, tenant_id: str, user_id: str, rtype: str, title: str | None, params: ReportParams,
                      schedule_id: str | None = None) -> ReportRow:
    row = ReportRow(
        id=new_id("rpt"), tenant_id=tenant_id, type=rtype, title=(title or default_title(rtype, params))[:300],
        params=params.model_dump(mode="json"), status="generating", created_by=user_id, created_at=utcnow(),
        schedule_id=schedule_id, sections=[],
    )
    db.add(row)
    db.flush()
    return row


def _verify(text: str, v: VerifierReport, facts: dict[str, Any], evidence: list[Evidence]) -> VerifierReport:
    """Narrator output is never trusted: re-verify citations API-side and merge with the provider's own report."""
    mine = ai_plane.verify_summary(text, facts, {e.id for e in evidence})
    return VerifierReport(
        passed=bool(v.passed and mine.passed), citation_validity=min(v.citation_validity, mine.citation_validity),
        claim_support_coverage=min(v.claim_support_coverage, mine.claim_support_coverage),
        invalid_evidence_ids=sorted({*v.invalid_evidence_ids, *mine.invalid_evidence_ids}),
        unsupported_claims=list(v.unsupported_claims), policy_violations=[*v.policy_violations, *mine.policy_violations],
        injection_flags=list(v.injection_flags),
    )


def _jsonable(facts: dict[str, Any]) -> dict[str, Any]:
    import json

    return json.loads(canonical_json({k: v for k, v in facts.items()}))


def _narrate(tenant_id: str, rtype: str, facts: dict[str, Any], evidence: list[Evidence]) -> tuple[str, Any, list[Any], dict[str, Any]]:
    """The tenant's configured narrator (or the deterministic one). A model/gateway failure degrades, never fails the report."""
    sel: dict[str, Any] = {}
    try:
        gw = ai_service.gateway_for(tenant_id, "report_narration")
        sel = ai_service.selection_for_run(tenant_id, "report_narration", gw)
        if gw.run_policy != "deterministic":  # the tenant opted in: model-backed narration through its own gateway
            from triagepilot.investigations import narrate_report_detailed  # type: ignore[import-not-found]

            r = narrate_report_detailed(rtype, dict(facts), list(evidence), gateway=gw, policy=gw.run_policy)
            if r.degraded or r.provider == "deterministic":  # record what ACTUALLY wrote the summary, not what was requested
                why = "; ".join(r.notes)[:256] if r.notes else "model output not used"
                sel = {**sel, "requested_provider": sel.get("provider"), "provider": "deterministic", "model": "deterministic",
                       "hosted": False, "requested_hosted": bool(sel.get("hosted")), "reason": why or "degraded"}
            return r.markdown, r.report, list(r.usage or []), sel
    except Exception:  # noqa: BLE001 - settings/gateway/model problem: fall through to the deterministic narrator
        pass
    try:
        narrate, _src = ai_plane.get_narrator()  # the deterministic narrator (also the test seam)
        text, v = narrate(rtype, dict(facts), list(evidence))
    except Exception:  # noqa: BLE001
        text, v = ai_plane.fallback_narrate(rtype, dict(facts), list(evidence))
    return text, v, [], sel


def generate_report(report_id: str, tenant_id: str) -> None:
    with otel.span("report.generate", report_id=report_id, tenant_id=tenant_id):
        _generate_report(report_id, tenant_id)


def _generate_report(report_id: str, tenant_id: str) -> None:
    """Build a report. Phase A (read + compute) and C (write) use short sessions; the narrator (a model call) runs
    between them with NO transaction open. Never raises: failures are stored sanitized on the report."""
    try:
        with tenant_session(tenant_id) as db:
            row = db.execute(select(ReportRow).where(ReportRow.tenant_id == tenant_id, ReportRow.id == report_id)).scalar_one_or_none()
            if row is None or row.status != "generating":
                return
            params = ReportParams(**row.params)
            rtype = row.type
            facts: dict[str, Any] = {}
            evidence: list[Evidence] = []
            metrics: SocMetrics | None = None
            if rtype == "incident":
                mat = reporting_calc.incident_material(db, tenant_id, params.case_id or "")
                sections, facts = reporting_calc.incident_sections(mat)
                evidence = [evidence_out(e) for e in mat["evidence"][:30]]
            else:
                metrics = reporting_calc.compute_metrics(db, tenant_id, params.window_from, params.window_to, params.timezone)
                sections = reporting_calc.soc_sections(metrics, db, tenant_id, executive=rtype == "executive")
                facts = reporting_calc.flatten("metrics", metrics)
                facts.update(reporting_calc.derived_facts(metrics))  # minutes/hours/days beside the raw seconds
            sec_dump = [s.model_dump(mode="json") for s in sections]
            metrics_dump = metrics.model_dump(mode="json") if metrics else None
        summary, verifier = None, None
        usage: list[Any] = []
        sel: dict[str, Any] = {}
        if params.include_ai_summary:  # outside any transaction
            text, v, usage, sel = _narrate(tenant_id, rtype, facts, evidence)
            summary, verifier = text, _verify(text, v, facts, evidence)
        with tenant_session(tenant_id) as db:
            row = db.execute(select(ReportRow).where(ReportRow.tenant_id == tenant_id, ReportRow.id == report_id)).scalar_one()
            row.metrics, row.sections = metrics_dump, sec_dump
            row.ai_summary = summary
            row.narrator_facts = _jsonable(facts) if summary else None  # what the summary may cite: resolvable later
            if summary:  # the model actually used for the narration (deterministic when the tenant did not opt in or it fell back)
                used = sel or {"purpose": "report_narration", "provider": "deterministic", "model": "deterministic", "hosted": False,
                               "reason": "gateway_unavailable"}
                row.ai_selection = ai_service.selection_with_usage(used, usage)
            row.ai_summary_verifier = verifier.model_dump(mode="json") if verifier else None
            if summary:
                row.sections = [*row.sections, ReportSection(
                    title="Executive summary (AI-generated)", kind="narrative", body=summary, provenance="generated",  # type: ignore[arg-type]
                    evidence_ids=sorted({i for i in [e.id for e in evidence] if i in summary}),
                    data={"verified": bool(verifier and verifier.passed)}).model_dump(mode="json")]
            row.status = "ready"
            row.content_hash = content_hash(row)
            notifications.emit(db, tenant_id, "report.ready", {"report_id": report_id, "type": rtype, "title": row.title[:300], "path": f"/v1/reports/{report_id}"},
                               dedup_key=f"report.ready:{report_id}")
            if usage:
                ai_service.record_usage(db, tenant_id, "report_narration", usage, ref=report_id, settings_version=sel.get("settings_version"))
            audit.record(db, tenant_id=tenant_id, actor="system:reports", action="report.generate", resource=f"report:{report_id}",
                         correlation_id=report_id, details={"type": rtype, "content_hash": row.content_hash,
                                                            "ai_summary_verified": bool(verifier and verifier.passed),
                                                            "ai_provider": sel.get("provider"), "ai_model": sel.get("model"),
                                                            "ai_fallback_reason": sel.get("reason") or None})
    except Exception as exc:  # noqa: BLE001
        log.error("report generation failed report=%s type=%s", report_id, type(exc).__name__, exc_info=True)
        try:
            with tenant_session(tenant_id) as db:
                row = db.execute(select(ReportRow).where(ReportRow.tenant_id == tenant_id, ReportRow.id == report_id)).scalar_one_or_none()
                if row is not None:
                    row.status, row.error = "failed", f"report generation failed ({type(exc).__name__})"
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------- exports


def export_json(r: Report) -> tuple[str, str, str]:
    return r.model_dump_json(indent=2), "application/json", "json"


def _csv_cell(v: Any) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in "=+-@\t\r" else s  # neutralize spreadsheet formula injection


def export_csv(r: Report) -> tuple[str, str, str]:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["report", _csv_cell(r.title)])
    w.writerow(["type", r.type])
    w.writerow(["content_sha256", r.content_hash or ""])
    w.writerow(["window", f"{r.params.window_from.isoformat()} .. {r.params.window_to.isoformat()}", r.params.timezone])
    for s in r.sections:
        w.writerow([])
        w.writerow([f"# {s.title}"])
        if s.kind == "table":
            w.writerow([_csv_cell(c) for c in s.data.get("columns", [])])
            for row in s.data.get("rows", []):
                w.writerow([_csv_cell(c) for c in row])
        elif s.kind == "metrics":
            w.writerow(["metric", "value"])
            for k, v in _flat(s.data).items():
                w.writerow([_csv_cell(k), _csv_cell(v)])
        elif s.kind == "timeline":
            w.writerow(["at", "type", "actor", "body", "reason"])
            for e in s.data.get("events", []):
                w.writerow([_csv_cell(e.get(k)) for k in ("at", "type", "actor", "body", "reason")])
        elif s.kind == "evidence":
            w.writerow(["id", "title", "source_type", "observed_at", "content_sha256", "raw_payload_sha256"])
            for e in s.data.get("items", []):
                w.writerow([_csv_cell(e.get(k)) for k in ("id", "title", "source_type", "observed_at", "content_sha256", "raw_payload_sha256")])
        else:
            w.writerow([_csv_cell(s.body)])
    return buf.getvalue(), "text/csv; charset=utf-8", "csv"


def _flat(d: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(_flat(v, key + "."))
        elif isinstance(v, list):
            out[key] = "; ".join(str(x) for x in v)
        else:
            out[key] = v
    return out


_CSS = """
body{font:14px/1.5 system-ui,Segoe UI,Arial,sans-serif;color:#111;max-width:900px;margin:24px auto;padding:0 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:24px 0 8px;border-bottom:1px solid #ccc;padding-bottom:4px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #bbb;padding:4px 8px;text-align:left;font-size:12px;vertical-align:top}
th{background:#f0f0f0}.meta{color:#555;font-size:12px}.gen{border-left:4px solid #6b46c1;padding-left:12px;background:#faf7ff}
.badge{display:inline-block;border:1px solid #666;border-radius:4px;padding:0 6px;font-size:11px;margin-left:6px}
code{font-size:11px;word-break:break-all}button{margin:12px 0;padding:6px 12px}
@media print{button{display:none}body{margin:0;max-width:none}h2{break-after:avoid}table{break-inside:auto}tr{break-inside:avoid}}
"""


def export_html(r: Report, *, for_pdf: bool = False) -> tuple[str, str, str]:
    e = html.escape
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{e(r.title)}</title><style>{_CSS}</style></head><body>",
           "" if for_pdf else "<button onclick='window.print()'>Print / Save as PDF</button>",  # the PDF has no scripts and no button
           f"<h1>{e(r.title)}</h1>",
           f"<p class='meta'>Type: {e(r.type)} &middot; Tenant: {e(r.tenant_id)} &middot; Window: "
           f"{e(r.params.window_from.isoformat())} to {e(r.params.window_to.isoformat())} ({e(r.params.timezone)}) &middot; "
           f"Generated: {e(r.created_at.isoformat())}<br>Content SHA-256: <code>{e(r.content_hash or 'n/a')}</code></p>"]
    for s in r.sections:
        gen = s.provenance == "generated"
        out.append(f"<h2>{e(s.title)}{'<span class=badge>AI-generated</span>' if gen else ''}</h2>")
        if s.kind == "table":
            cols = s.data.get("columns", [])
            out.append("<table><tr>" + "".join(f"<th>{e(str(c))}</th>" for c in cols) + "</tr>")
            out += ["<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in row) + "</tr>" for row in s.data.get("rows", [])]
            out.append("</table>")
        elif s.kind == "metrics":
            out.append("<table>" + "".join(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in _flat(s.data).items()) + "</table>")
        elif s.kind == "timeline":
            out.append("<table><tr><th>At</th><th>Type</th><th>Actor</th><th>Detail</th></tr>" + "".join(
                f"<tr><td>{e(str(x.get('at')))}</td><td>{e(str(x.get('type')))}</td><td>{e(str(x.get('actor')))}</td>"
                f"<td>{e(str(x.get('body') or x.get('reason') or ''))}</td></tr>" for x in s.data.get("events", [])) + "</table>")
        elif s.kind == "evidence":
            out.append("<table><tr><th>Evidence</th><th>Title</th><th>Observed</th><th>SHA-256</th></tr>" + "".join(
                f"<tr><td>{e(str(x.get('id')))}</td><td>{e(str(x.get('title')))}</td><td>{e(str(x.get('observed_at')))}</td>"
                f"<td><code>{e(str(x.get('content_sha256')))}</code></td></tr>" for x in s.data.get("items", [])) + "</table>")
        else:
            out.append(f"<div class='{'gen' if gen else ''}'>" + "".join(f"<p>{e(p)}</p>" for p in s.body.split("\n\n")) + "</div>")
            if s.evidence_ids:
                out.append(f"<p class='meta'>Cited evidence: {e(', '.join(s.evidence_ids))}</p>")
    if r.ai_summary_verifier:
        v = r.ai_summary_verifier
        out.append(f"<p class='meta'>AI summary verifier: {'passed' if v.passed else 'NOT VERIFIED'} (citation validity {v.citation_validity}, "
                   f"coverage {v.claim_support_coverage})</p>")
    out.append("</body></html>")
    return "".join(out), "text/html; charset=utf-8", "html"


EXPORTERS = {"json": export_json, "csv": export_csv, "html": export_html}


# ---------------------------------------------------------------- schedules


def next_run(frequency: str, tz_name: str, after: datetime) -> datetime:
    """Next 06:00 local time strictly after ``after``: daily; weekly on Monday; monthly on the 1st."""
    z = reporting_calc.zone(tz_name)
    local = after.astimezone(z)
    day = local.date()
    at = time(6, 0)
    if frequency == "daily":
        cand = datetime.combine(day, at, tzinfo=z)
        if cand <= local:
            cand = datetime.combine(day + timedelta(days=1), at, tzinfo=z)
    elif frequency == "weekly":
        ahead = (7 - day.weekday()) % 7
        cand = datetime.combine(day + timedelta(days=ahead), at, tzinfo=z)
        if cand <= local:
            cand = datetime.combine(day + timedelta(days=ahead + 7), at, tzinfo=z)
    else:
        first = day.replace(day=1)
        cand = datetime.combine(first, at, tzinfo=z)
        if cand <= local:
            nm = (first.replace(day=28) + timedelta(days=4)).replace(day=1)
            cand = datetime.combine(nm, at, tzinfo=z)
    return cand.astimezone(UTC)


def params_for_schedule(s: ReportScheduleRow, now: datetime) -> ReportParams:
    return ReportParams(window_from=now - WINDOWS[s.window], window_to=now, timezone=s.timezone, include_ai_summary=True)


def run_schedule_now(db: Session, s: ReportScheduleRow, user_id: str, now: datetime, *, advance: bool) -> ReportRow:
    row = create_report_row(db, tenant_id=s.tenant_id, user_id=user_id, rtype=s.type, title=f"{s.title} ({now.date().isoformat()})",
                            params=params_for_schedule(s, now), schedule_id=s.id)
    s.last_run_at, s.last_report_id = now, row.id
    if advance:
        s.next_run_at = next_run(s.frequency, s.timezone, now)
    return row


def run_due_schedules(now: datetime | None = None) -> list[str]:
    """Scheduler tick: create (and generate) reports for every enabled, due schedule in every tenant. Sends nothing."""
    now = now or utcnow()
    with system_session() as db:
        tenants = list(db.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    created: list[tuple[str, str]] = []
    for tid in tenants:
        with tenant_session(tid) as db:
            due = db.execute(select(ReportScheduleRow).where(
                ReportScheduleRow.tenant_id == tid, ReportScheduleRow.enabled.is_(True), ReportScheduleRow.next_run_at <= now
            ).with_for_update()).scalars().all()
            for s in due:
                row = run_schedule_now(db, s, "system:scheduler", now, advance=True)
                audit.record(db, tenant_id=tid, actor="system:scheduler", action="report_schedule.run", resource=f"report_schedule:{s.id}",
                             correlation_id=row.id, details={"report_id": row.id, "recipients_stored_not_sent": len(s.recipients)})
                created.append((tid, row.id))
    for tid, rid in created:  # generation happens after the schedule transaction committed
        generate_report(rid, tid)
    return [rid for _, rid in created]
