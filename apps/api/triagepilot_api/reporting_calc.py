"""Report computation: live SOC metrics (timezone-aware day buckets), report sections, facts for the narrator.

Everything here is computed from this tenant's rows only (FR-020): every query carries ``tenant_id ==`` and the
case/alert/evidence ids reachable from a report are re-checked against the tenant.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import select
from sqlalchemy.orm import Session
from tp_telemetry import utcnow
from triagepilot_schemas import (
    ActionStatus,
    AlertStatus,
    MetricSeriesPoint,
    Priority,
    ReportSection,
    RunStatus,
    SocMetrics,
    TechniqueStat,
)

from . import intel, rollups
from .db.models import (
    LEAN_ALERT,
    LEAN_RUN_KEEP_RESULT,
    ActionRequestRow,
    AlertRow,
    CaseAlertRow,
    CaseEventRow,
    CaseRow,
    EvidenceRow,
    IncidentRow,
    InvestigationRunRow,
    PageRow,
    RawEventRow,
    VulnerabilityRow,
)
from .errors import ApiError

MAX_WINDOW_DAYS = 92
METRICS_DEPS = ("alerts", "investigation_runs", "cases", "case_events", "case_alerts", "action_requests", "pages", "incidents", "ai_usage")


def zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise ApiError("VALIDATION_ERROR", f"unknown timezone '{name}' (use an IANA name such as 'Asia/Kolkata')") from exc


def validate_window(wf: datetime, wt: datetime) -> None:
    if wt <= wf:
        raise ApiError("VALIDATION_ERROR", "window_to must be after window_from")
    if wt - wf > timedelta(days=MAX_WINDOW_DAYS):
        raise ApiError("VALIDATION_ERROR", f"report window must not exceed {MAX_WINDOW_DAYS} days")


def _slug(text: str, limit: int = 40) -> str:
    """Metric-key-safe label (no spaces/punctuation) so every disposition can be cited as [metrics.dispositions.<key>]."""
    import re

    return re.sub(r"[^a-z0-9_.-]+", "_", text.strip().lower())[:limit].strip("_") or "unspecified"


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p
    lo, hi = math.floor(k), math.ceil(k)
    return round(s[lo] + (s[hi] - s[lo]) * (k - lo), 2)


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def ensure_rollups(db: Session, tenant_id: str) -> bool:
    """True when the tenant's rollups are built. A never-built tenant is built now (once), in a write transaction: on the caller's own
    session when it is writable, else on a separate short session after the caller's read transaction is released."""
    from .db.base import tenant_session

    st = rollups.tenant_state(db, tenant_id)
    if st is not None and st.complete:
        return True
    read_only = bool(db.get_bind().get_execution_options().get("tp_read"))  # type: ignore[union-attr]
    try:
        if read_only:
            db.rollback()  # no second connection while this one holds a snapshot
            with tenant_session(tenant_id) as wdb:
                rollups.rebuild(wdb, tenant_id)
        else:
            rollups.rebuild(db, tenant_id)
            db.flush()
        return True
    except Exception:  # noqa: BLE001 - rollups are an optimisation: fall back to the live computation
        return False


def compute_metrics(db: Session, tenant_id: str, wf: datetime, wt: datetime, tz_name: str = "UTC") -> SocMetrics:
    """SOC metrics from the incremental rollups (full 15-minute buckets) + a live head/tail. Equal to compute_metrics_live."""
    validate_window(wf, wt)
    tz = zone(tz_name)
    if not ensure_rollups(db, tenant_id):
        return compute_metrics_live(db, tenant_id, wf, wt, tz_name)
    return rollups.metrics_from_rollups(db, tenant_id, wf, wt, tz_name, tz, utcnow())


def compute_metrics_live(db: Session, tenant_id: str, wf: datetime, wt: datetime, tz_name: str = "UTC") -> SocMetrics:
    """The original full computation (loads every row in the window). Kept as the reference the rollups are tested against and as the
    fallback when rollups cannot be built."""
    validate_window(wf, wt)
    tz = zone(tz_name)
    now = utcnow()
    alerts = db.execute(select(AlertRow).options(*LEAN_ALERT).where(AlertRow.tenant_id == tenant_id, AlertRow.first_seen >= wf, AlertRow.first_seen <= wt)).scalars().all()
    by_prio = Counter({p: 0 for p in Priority})
    by_status = Counter({s: 0 for s in AlertStatus})
    tech_counts: dict[str, dict[str, Any]] = defaultdict(lambda: {"n": 0, "open": 0, "last": None})
    for a in alerts:
        by_prio[Priority(a.priority)] += 1
        by_status[AlertStatus(a.status)] += 1
        for t in set(a.attack_techniques):
            c = tech_counts[t]
            c["n"] += 1
            c["open"] += int(a.status not in {"closed", "suppressed"})
            c["last"] = a.last_seen if c["last"] is None else max(c["last"], a.last_seen)
    catalog = intel.attack_catalog()
    top = []
    for t, c in sorted(tech_counts.items(), key=lambda kv: (-kv[1]["n"], kv[0]))[:8]:
        info = catalog.get(t)
        top.append(TechniqueStat(technique=t, name=info["name"] if info else t, tactics=info["tactics"] if info else [],
                                 description=info["summary"] if info else "", alert_count=c["n"], open_alert_count=c["open"],
                                 last_seen=c["last"], url=intel.technique_url(t)))

    runs = db.execute(select(InvestigationRunRow).options(*LEAN_RUN_KEEP_RESULT).where(InvestigationRunRow.tenant_id == tenant_id,
                                                        InvestigationRunRow.created_at >= wf, InvestigationRunRow.created_at <= wt)).scalars().all()
    run_status = Counter({s: 0 for s in RunStatus})
    verdicts: Counter[str] = Counter()
    nano, unmetered, validities = 0, 0, []  # cost in integer nano-USD so rollups and live sum identically
    for r in runs:
        run_status[RunStatus(r.status)] += 1
        if r.verdict:
            verdicts[f"verdict:{r.verdict}"] += 1
        for u in r.usage:  # an unknown price (None) is excluded from the sum and counted, never treated as 0
            if u.get("cost_usd") is None:
                unmetered += u.get("provider") not in ("deterministic", "stub")
            else:
                nano += round(float(u["cost_usd"]) * 1e9)
        v = (r.result or {}).get("verifier")
        if v and v.get("citation_validity") is not None:
            validities.append(float(v["citation_validity"]))

    # time to triage: alert ingested -> first investigation started (per alert)
    first_run: dict[str, datetime] = {}
    for r in db.execute(select(InvestigationRunRow.alert_id, InvestigationRunRow.created_at).where(
            InvestigationRunRow.tenant_id == tenant_id)).all():
        first_run[r.alert_id] = min(first_run.get(r.alert_id, _aware(r.created_at)), _aware(r.created_at))
    triage = [(first_run[a.id] - _aware(a.created_at)).total_seconds() for a in alerts if a.id in first_run]
    triage = [t for t in triage if t >= 0]

    cases = db.execute(select(CaseRow).where(CaseRow.tenant_id == tenant_id)).scalars().all()
    opened = [c for c in cases if wf <= _aware(c.created_at) <= wt]
    closed = [c for c in cases if c.status == "closed" and wf <= _aware(c.updated_at) <= wt]
    for c in closed:
        if c.closure_reason:
            verdicts[f"closed:{_slug(c.closure_reason)}"] += 1
    close_secs = [(_aware(c.updated_at) - _aware(c.created_at)).total_seconds() for c in closed]
    horizon = min(now, wt)
    sla = [c for c in cases if c.status not in {"resolved", "closed"} and c.sla_due_at and _aware(c.sla_due_at) < horizon
           and _aware(c.created_at) <= wt]

    actions = db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == tenant_id, ActionRequestRow.created_at >= wf,
                                                        ActionRequestRow.created_at <= wt)).scalars().all()
    act_status = Counter({s: 0 for s in ActionStatus})
    for a in actions:
        st = "expired" if a.status in {"pending_approval", "approved"} and _aware(a.expires_at) <= now else a.status
        act_status[ActionStatus(st)] += 1
    pages = db.execute(select(PageRow.id).where(PageRow.tenant_id == tenant_id, PageRow.created_at >= wf, PageRow.created_at <= wt)).all()

    # day buckets in the report timezone (storage stays UTC)
    d0, d1 = wf.astimezone(tz).date(), wt.astimezone(tz).date()
    days = [(d0 + timedelta(days=i)).isoformat() for i in range((d1 - d0).days + 1)]
    series = {d: {"alerts": 0, "closed": 0, "investigations": 0} for d in days}

    def bucket(t: datetime, key: str) -> None:
        d = _aware(t).astimezone(tz).date().isoformat()
        if d in series:
            series[d][key] += 1

    for a in alerts:
        bucket(a.first_seen, "alerts")
        if a.status == "closed":
            bucket(a.updated_at, "closed")
    for r in runs:
        bucket(r.created_at, "investigations")

    return SocMetrics(
        window_from=wf, window_to=wt, timezone=tz_name, alerts_ingested=len(alerts),
        alerts_by_priority=dict(by_prio), alerts_by_status=dict(by_status), dispositions=dict(verdicts),
        time_to_triage_p50_s=percentile(triage, 0.5), time_to_triage_p90_s=percentile(triage, 0.9),
        time_to_close_p50_s=percentile(close_secs, 0.5), investigations_total=len(runs), investigations_by_status=dict(run_status),
        citation_validity_avg=round(math.fsum(validities) / len(validities), 3) if validities else None, ai_cost_usd=round(nano / 1e9, 4),
        **({"ai_unmetered_calls": unmetered} if "ai_unmetered_calls" in SocMetrics.model_fields else {}),
        actions_by_status=dict(act_status), cases_opened=len(opened), cases_closed=len(closed), sla_breaches=len(sla),
        pages_sent=len(pages), top_techniques=top, series=[MetricSeriesPoint(day=d, **v) for d, v in series.items()],
    )


def flatten(prefix: str, obj: Any, out: dict[str, Any] | None = None) -> dict[str, Any]:
    """Dotted metric keys for the narrator: metrics.alerts_by_priority.critical, metrics.top_techniques.0.technique ..."""
    out = {} if out is None else out
    if hasattr(obj, "model_dump"):
        obj = obj.model_dump(mode="json")
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(f"{prefix}.{getattr(k, 'value', k)}", v, out)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:50]):
            flatten(f"{prefix}.{i}", v, out)
    elif obj is not None:
        out[prefix] = obj
    return out


def derived_facts(m: SocMetrics) -> dict[str, float]:
    """Human-unit display facts for the narrator (it may only state exact fact values). Raw seconds facts stay too.

    Each is ``round(seconds / unit, 1)`` and omitted when its source is null; days only when the value is >= 1 day.
    """
    out: dict[str, float] = {}
    if m.time_to_triage_p50_s is not None:
        out["metrics.time_to_triage_p50_minutes"] = round(m.time_to_triage_p50_s / 60, 1)
    if m.time_to_triage_p90_s is not None:
        out["metrics.time_to_triage_p90_minutes"] = round(m.time_to_triage_p90_s / 60, 1)
    if m.time_to_close_p50_s is not None:
        out["metrics.time_to_close_p50_hours"] = round(m.time_to_close_p50_s / 3600, 1)
        if m.time_to_close_p50_s >= 86400:
            out["metrics.time_to_close_p50_days"] = round(m.time_to_close_p50_s / 86400, 1)
    return out


# ---------------------------------------------------------------- sections


def _pct_tbl(d: dict[Any, int]) -> list[dict[str, Any]]:
    return [{"name": str(getattr(k, "value", k)), "count": v} for k, v in d.items()]


def soc_sections(m: SocMetrics, db: Session, tenant_id: str, executive: bool = False) -> list[ReportSection]:
    secs: list[ReportSection] = []
    if executive:
        incs = db.execute(select(IncidentRow).where(IncidentRow.tenant_id == tenant_id, IncidentRow.status == "open")).scalars().all()
        vulns = db.execute(select(VulnerabilityRow).where(VulnerabilityRow.tenant_id == tenant_id)).scalars().all()
        exploited = [v for v in vulns if v.exploited_status == "known_exploited" and v.patch_state in {"unpatched", "patch_available"}]
        crit_open = m.alerts_by_priority.get(Priority.CRITICAL, 0) + m.alerts_by_priority.get(Priority.HIGH, 0)
        secs.append(ReportSection(title="Risk posture", kind="metrics", data={
            "open_incidents": len(incs), "critical_open_incidents": len([i for i in incs if i.priority == "critical"]),
            "critical_and_high_alerts_in_window": crit_open, "known_exploited_vulnerabilities_open": len(exploited),
            "pages_sent": m.pages_sent, "sla_breaches": m.sla_breaches}))
    secs.append(ReportSection(title="Alert volume and priority", kind="metrics", data={
        "alerts_ingested": m.alerts_ingested, "by_priority": {str(k.value): v for k, v in m.alerts_by_priority.items()},
        "by_status": {str(k.value): v for k, v in m.alerts_by_status.items()}}))
    secs.append(ReportSection(title="Response performance", kind="metrics", data={
        "time_to_triage_p50_s": m.time_to_triage_p50_s, "time_to_triage_p90_s": m.time_to_triage_p90_s,
        "time_to_close_p50_s": m.time_to_close_p50_s, "cases_opened": m.cases_opened, "cases_closed": m.cases_closed,
        "sla_breaches": m.sla_breaches, "actions_by_status": {str(k.value): v for k, v in m.actions_by_status.items()}}))
    secs.append(ReportSection(title="AI investigations and cost", kind="metrics", data={
        "investigations_total": m.investigations_total, "by_status": {str(k.value): v for k, v in m.investigations_by_status.items()},
        "citation_validity_avg": m.citation_validity_avg, "ai_cost_usd": m.ai_cost_usd, "dispositions": m.dispositions}))
    secs.append(ReportSection(title="Top ATT&CK techniques", kind="table", data={
        "columns": ["technique", "name", "alerts", "open"],
        "rows": [[t.technique, t.name, t.alert_count, t.open_alert_count] for t in m.top_techniques]}))
    secs.append(ReportSection(title="Daily activity", kind="table", data={
        "columns": ["day", "alerts", "closed", "investigations"], "rows": [[p.day, p.alerts, p.closed, p.investigations] for p in m.series]}))
    return secs


def incident_material(db: Session, tenant_id: str, case_id: str) -> dict[str, Any]:
    """Everything an incident report needs, all re-filtered by tenant. Raises NOT_FOUND for other tenants' cases."""
    from .errors import not_found

    case = db.execute(select(CaseRow).where(CaseRow.tenant_id == tenant_id, CaseRow.id == case_id)).scalar_one_or_none()
    if case is None:
        raise not_found("case")
    timeline = db.execute(select(CaseEventRow).where(CaseEventRow.tenant_id == tenant_id, CaseEventRow.case_id == case_id)
                          .order_by(CaseEventRow.seq)).scalars().all()
    alert_ids = list(db.execute(select(CaseAlertRow.alert_id).where(CaseAlertRow.tenant_id == tenant_id, CaseAlertRow.case_id == case_id)).scalars())
    alerts = db.execute(select(AlertRow).where(AlertRow.tenant_id == tenant_id, AlertRow.id.in_(alert_ids or ["-"]))).scalars().all()
    actions = db.execute(select(ActionRequestRow).where(ActionRequestRow.tenant_id == tenant_id, ActionRequestRow.case_id == case_id)
                         .order_by(ActionRequestRow.created_at)).scalars().all()
    runs = db.execute(select(InvestigationRunRow).where(InvestigationRunRow.tenant_id == tenant_id,
                                                        InvestigationRunRow.alert_id.in_(alert_ids or ["-"]))
                      .order_by(InvestigationRunRow.created_at.desc())).scalars().all()
    ev = db.execute(select(EvidenceRow).where(EvidenceRow.tenant_id == tenant_id, EvidenceRow.alert_id.in_(alert_ids or ["-"]))
                    .order_by(EvidenceRow.observed_at).limit(200)).scalars().all()
    raws = {r.id: r for r in db.execute(select(RawEventRow).where(RawEventRow.tenant_id == tenant_id, RawEventRow.id.in_(
        [e.raw_event_id for e in ev if e.raw_event_id] or ["-"]))).scalars()}
    return {"case": case, "timeline": timeline, "alerts": alerts, "actions": actions, "runs": runs, "evidence": ev, "raws": raws}


def incident_sections(mat: dict[str, Any]) -> tuple[list[ReportSection], dict[str, Any]]:
    c: CaseRow = mat["case"]
    iso = lambda d: _aware(d).isoformat().replace("+00:00", "Z") if d else None  # noqa: E731
    secs = [
        ReportSection(title="Case overview", kind="metrics", data={
            "case_id": c.id, "title": c.title, "severity": c.severity, "status": c.status, "owner_id": c.owner_id,
            "created_at": iso(c.created_at), "sla_due_at": iso(c.sla_due_at), "closure_reason": c.closure_reason, "tags": c.tags}),
        ReportSection(title="Timeline", kind="timeline", data={"events": [
            {"at": iso(e.timestamp), "type": e.event_type, "actor": e.actor, "body": e.body, "reason": e.reason,
             "before": e.before, "after": e.after} for e in mat["timeline"]]}),
        ReportSection(title="Linked alerts", kind="table", data={
            "columns": ["alert_id", "title", "priority", "score", "status", "occurrences"],
            "rows": [[a.id, a.title, a.priority, a.risk_score, a.status, a.occurrence_count] for a in mat["alerts"]]}),
        ReportSection(title="Response actions", kind="table", data={
            "columns": ["action_id", "type", "target", "status", "proposed_by", "approvals", "policy_version"],
            "rows": [[x.id, x.action_type, x.target, x.status, x.proposed_by,
                      ", ".join(f"{a.get('approver')}:{a.get('decision')}" for a in x.approvals) or "-", x.policy_version] for x in mat["actions"]]}),
        ReportSection(title="Evidence", kind="evidence", evidence_ids=[e.id for e in mat["evidence"]], data={"items": [
            {"id": e.id, "title": e.title, "source_type": e.source_type, "observed_at": iso(e.observed_at), "content_sha256": e.hash,
             "raw_payload_sha256": mat["raws"][e.raw_event_id].payload_hash if e.raw_event_id in mat["raws"] else None,
             "provenance": e.provenance} for e in mat["evidence"]]}),
    ]
    latest = next((r for r in mat["runs"] if r.result), None)
    if latest is not None:
        res = latest.result or {}
        cited = sorted({i for cl in res.get("claims", []) for i in cl.get("evidence_ids", [])})
        secs.append(ReportSection(
            title="AI investigation findings", kind="narrative", provenance="generated",  # type: ignore[arg-type]
            body=str(res.get("summary", "")), evidence_ids=cited,
            data={"run_id": latest.id, "verdict": res.get("verdict"), "confidence": res.get("confidence"), "status": latest.status,
                  "next_steps": res.get("next_steps", []), "unknowns": res.get("unknowns", [])}))
    executed = [a for a in mat["actions"] if a.status == "executed"]
    pending = [a for a in mat["actions"] if a.status in {"pending_approval", "approved"}]
    facts = {
        "case.title": c.title, "case.status": c.status, "case.severity": c.severity, "timeline.count": len(mat["timeline"]),
        "alerts.count": len(mat["alerts"]), "actions.executed": len(executed), "actions.pending": len(pending),
        "actions.total": len(mat["actions"]), "runs.count": len(mat["runs"]), "evidence.count": len(mat["evidence"]),
    }
    return secs, facts


def day_range_label(wf: datetime, wt: datetime, tz: str) -> str:
    z = zone(tz)
    return f"{wf.astimezone(z).date().isoformat()} to {wt.astimezone(z).date().isoformat()} ({tz})"
