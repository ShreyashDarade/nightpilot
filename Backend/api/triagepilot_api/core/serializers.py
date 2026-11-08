"""ORM row -> shared Pydantic model conversions (API contract shapes)."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.enrichment import DatasetUnavailable, resolve
from triagepilot_api.db.models import (
    ActionRequestRow,
    AlertRow,
    AuditEventRow,
    CaseAlertRow,
    CaseEventRow,
    CaseRow,
    ConnectorRow,
    EvidenceRow,
    InvestigationRunRow,
    MembershipRow,
    NormalizedEventRow,
    RunEvidenceRow,
    TenantRow,
    UserRow,
)
from triagepilot_schemas import (
    ActionRequest,
    AlertDetail,
    AlertDetection,
    AlertDetectorInfo,
    AlertSummary,
    AuditEvent,
    Case,
    CaseEvent,
    CaseSummary,
    Connector,
    ConnectorHealth,
    Entity,
    Evidence,
    InvestigationResult,
    InvestigationRun,
    InvestigationRunSummary,
    ModelUsage,
    NormalizedEvent,
    RunStep,
    ScoreResult,
    TechniqueRef,
    Tenant,
    User,
)


def tenant_out(r: TenantRow) -> Tenant:
    return Tenant(id=r.id, name=r.name, parent_id=r.parent_id, region=r.region, status=r.status)  # type: ignore[arg-type]


def user_out(u: UserRow, role: str) -> User:
    return User(id=u.id, email=u.email, display_name=u.display_name, role=role)  # type: ignore[arg-type]


def event_out(r: NormalizedEventRow) -> NormalizedEvent:
    return NormalizedEvent(
        id=r.id, tenant_id=r.tenant_id, raw_event_id=r.raw_event_id, source=r.source,
        source_event_id=r.source_event_id, event_time=r.event_time, event_type=r.event_type,
        ocsf_class_uid=r.ocsf_class_uid, severity_native=r.severity_native, title=r.title,
        entities=[Entity(**e) for e in r.entities], fields=r.fields, extensions=r.extensions,
        attack_techniques=r.attack_techniques, schema_version=r.schema_version, parser_version=r.parser_version,
    )


def evidence_out(r: EvidenceRow) -> Evidence:
    return Evidence(
        id=r.id, tenant_id=r.tenant_id, source_type=r.source_type, source_ref=r.source_ref,  # type: ignore[arg-type]
        title=r.title, snippet=r.snippet, fields=r.fields, observed_at=r.observed_at, hash=r.hash,
        access_label=r.access_label, provenance=r.provenance,  # type: ignore[arg-type]
    )


def latest_run_status(db: Session, tenant_id: str, alert_id: str) -> str | None:
    return db.execute(
        select(InvestigationRunRow.status)
        .where(InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.alert_id == alert_id)
        .order_by(InvestigationRunRow.created_at.desc())
        .limit(1)
    ).scalar_one_or_none()


def latest_run_statuses(db: Session, tenant_id: str, alert_ids: list[str]) -> dict[str, str]:
    """alert id -> status of its most recent run, in ONE query (the list endpoints used to issue one per alert)."""
    if not alert_ids:
        return {}
    out: dict[str, str] = {}
    rows = db.execute(
        select(InvestigationRunRow.alert_id, InvestigationRunRow.status)
        .where(InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.alert_id.in_(alert_ids))
        .order_by(InvestigationRunRow.created_at.desc())
    ).all()
    for aid, st in rows:
        out.setdefault(aid, st)  # newest first: the first row per alert is its latest run
    return out


def technique_refs(ids: list[str]) -> list[TechniqueRef]:
    """Each stored technique id resolved against the loaded ATT&CK release. Never raises and never drops an id: an id the release does not know is ``unknown``, and when the dataset
    itself cannot be read every id is ``unavailable`` (a listing of alerts must not fail because the reference data did)."""
    out: list[TechniqueRef] = []
    for tid in ids:
        try:
            r = resolve(tid)
        except DatasetUnavailable:
            out.append(TechniqueRef(requested_id=tid, status="unavailable"))
            continue
        out.append(TechniqueRef(requested_id=tid, current_id=r.current_id, status=r.status, name=r.name, tactics=list(r.tactics)))
    return out


def _detection(r: AlertRow, title: str) -> AlertDetection | None:
    d = r.detection
    if not d or d.get("kind") != "sigma":  # a detector's alert carries ``detector`` instead
        return None
    return AlertDetection(rule_id=d["rule_id"], sigma_id=d["sigma_id"], rule_version=int(d["rule_version"]), rule_title=title, level=d["level"], runtime_version=d["runtime_version"],
                          rule_author=d.get("rule_author"), rule_license=d.get("rule_license"))


def _detector(r: AlertRow) -> AlertDetectorInfo | None:
    d = r.detection
    if not d or d.get("kind") != "detector":
        return None
    return AlertDetectorInfo(detector_id=d["detector_id"], detector_version=d["detector_version"], category=d["category"], severity=d["severity"], explanation=d["explanation"])


def alert_summary(r: AlertRow, run_status: str | None = None) -> AlertSummary:
    return AlertSummary(
        id=r.id, tenant_id=r.tenant_id, title=r.title, priority=r.priority, risk_score=r.risk_score,  # type: ignore[arg-type]
        status=r.status, source=r.source,  # type: ignore[arg-type]
        primary_entity=Entity(**r.primary_entity) if r.primary_entity else None,
        first_seen=r.first_seen, last_seen=r.last_seen, occurrence_count=r.occurrence_count,
        owner_id=r.owner_id, case_id=r.case_id, attack_techniques=r.attack_techniques, technique_refs=technique_refs(r.attack_techniques),
        detection=_detection(r, r.title), detector=_detector(r), latest_run_status=run_status,  # type: ignore[arg-type]
    )


def alert_detail(db: Session, r: AlertRow) -> AlertDetail:
    events = db.execute(
        select(NormalizedEventRow.id).where(NormalizedEventRow.tenant_id == r.tenant_id, NormalizedEventRow.alert_id == r.id)
        .order_by(NormalizedEventRow.event_time)
    ).scalars().all()
    ev = db.execute(
        select(EvidenceRow).where(EvidenceRow.tenant_id == r.tenant_id, EvidenceRow.alert_id == r.id)
        .order_by(EvidenceRow.observed_at)
    ).scalars().all()
    from triagepilot_api.db.models import AlertLinkRow

    links = db.execute(
        select(AlertLinkRow).where(
            AlertLinkRow.tenant_id == r.tenant_id, AlertLinkRow.unlinked_at.is_(None),
            (AlertLinkRow.alert_id == r.id) | (AlertLinkRow.other_alert_id == r.id),
        )
    ).scalars().all()
    related, reasons = [], list(r.correlation_reasons)
    for ln in links:
        other = ln.other_alert_id if ln.alert_id == r.id else ln.alert_id
        if other not in related:
            related.append(other)
        for why in ln.reasons:
            text = f"{other}: {why} [{ln.rule_id} {ln.rule_version}, {ln.provenance}]"
            if text not in reasons:
                reasons.append(text)
    base = alert_summary(r, latest_run_status(db, r.tenant_id, r.id)).model_dump()
    return AlertDetail(
        **base, fingerprint=r.fingerprint, score=ScoreResult(**r.score),
        entities=[Entity(**e) for e in r.entities], event_ids=list(events),
        evidence=[evidence_out(e) for e in ev], related_alert_ids=related, correlation_reasons=reasons,
    )


def run_summary(r: InvestigationRunRow) -> InvestigationRunSummary:
    return InvestigationRunSummary(
        id=r.id, tenant_id=r.tenant_id, alert_id=r.alert_id, status=r.status, template=r.template,  # type: ignore[arg-type]
        created_at=r.created_at, finished_at=r.finished_at, verdict=r.verdict, confidence=r.confidence,
    )


def run_out(db: Session, r: InvestigationRunRow) -> InvestigationRun:
    ev_rows = db.execute(
        select(EvidenceRow)
        .join(RunEvidenceRow, RunEvidenceRow.evidence_id == EvidenceRow.id)
        .where(RunEvidenceRow.tenant_id == r.tenant_id, RunEvidenceRow.run_id == r.id, EvidenceRow.tenant_id == r.tenant_id)
        .order_by(RunEvidenceRow.id)
    ).scalars().all()
    return InvestigationRun(
        **run_summary(r).model_dump(), requested_by=r.requested_by, model_policy=r.model_policy,
        prompt_version=r.prompt_version, retrieval_version=r.retrieval_version,
        steps=[RunStep(**s) for s in r.steps], evidence=[evidence_out(e) for e in ev_rows],
        usage=[ModelUsage(**u) for u in r.usage],
        result=InvestigationResult(**r.result) if r.result else None, error=r.error, ai_selection=r.ai_selection,
    )


def case_event_out(r: CaseEventRow) -> CaseEvent:
    return CaseEvent(
        id=r.id, case_id=r.case_id, event_type=r.event_type, actor=r.actor, timestamp=r.timestamp,
        before=r.before, after=r.after, body=r.body, reason=r.reason,
    )


def case_summary(db: Session, r: CaseRow) -> CaseSummary:
    alert_ids = db.execute(
        select(CaseAlertRow.alert_id).where(CaseAlertRow.tenant_id == r.tenant_id, CaseAlertRow.case_id == r.id)
        .order_by(CaseAlertRow.id)
    ).scalars().all()
    return CaseSummary(
        id=r.id, tenant_id=r.tenant_id, title=r.title, severity=r.severity, status=r.status,  # type: ignore[arg-type]
        owner_id=r.owner_id, alert_ids=list(alert_ids), sla_due_at=r.sla_due_at, created_at=r.created_at,
        updated_at=r.updated_at, tags=r.tags,
    )


def case_summaries(db: Session, rows: list[CaseRow]) -> list[CaseSummary]:
    """The summaries of a PAGE of cases with one query for all their alert ids (``case_summary`` per case was one query each: the N+1 behind GET /cases)."""
    if not rows:
        return []
    by_case: dict[str, list[str]] = {}
    ids = [r.id for r in rows]
    for i in range(0, len(ids), 500):
        for case_id, alert_id in db.execute(
            select(CaseAlertRow.case_id, CaseAlertRow.alert_id).where(CaseAlertRow.tenant_id == rows[0].tenant_id, CaseAlertRow.case_id.in_(ids[i:i + 500])).order_by(CaseAlertRow.id)
        ):
            by_case.setdefault(case_id, []).append(alert_id)
    return [CaseSummary(
        id=r.id, tenant_id=r.tenant_id, title=r.title, severity=r.severity, status=r.status,  # type: ignore[arg-type]
        owner_id=r.owner_id, alert_ids=by_case.get(r.id, []), sla_due_at=r.sla_due_at, created_at=r.created_at, updated_at=r.updated_at, tags=r.tags,
    ) for r in rows]


def people_for(db: Session, tenant_id: str, ids: list[str]) -> dict[str, tuple[str, str]]:
    """{user id: (display name, role)} for members of ONE tenant; unknown ids (``system``, deleted users) are simply absent."""
    wanted = sorted({i for i in ids if i})
    if not wanted:
        return {}
    rows = db.execute(
        select(UserRow.id, UserRow.display_name, MembershipRow.role)
        .join(MembershipRow, MembershipRow.user_id == UserRow.id)
        .where(MembershipRow.tenant_id == tenant_id, UserRow.id.in_(wanted))
    ).all()
    return {uid: (name, role) for uid, name, role in rows}


def action_out(r: ActionRequestRow, db: Session | None = None, people: dict[str, tuple[str, str]] | None = None) -> ActionRequest:
    from triagepilot.telemetry import utcnow

    if people is None and db is not None:
        people = people_for(db, r.tenant_id, [r.proposed_by])
    who = (people or {}).get(r.proposed_by)
    status = r.status
    if status in {"pending_approval", "approved"} and utcnow() >= r.expires_at:
        status = "expired"  # derived: expiry is enforced by the gate regardless of the stored status
    return ActionRequest(
        id=r.id, tenant_id=r.tenant_id, case_id=r.case_id, action_type=r.action_type, target=r.target,  # type: ignore[arg-type]
        rationale=r.rationale, evidence_ids=r.evidence_ids, risk_level=r.risk_level,  # type: ignore[arg-type]
        expected_effect=r.expected_effect, rollback=r.rollback, proposed_by=r.proposed_by,
        proposed_by_name=who[0] if who else None, proposed_by_role=who[1] if who else None,
        status=status, policy_version=r.policy_version, required_approvals=r.required_approvals,  # type: ignore[arg-type]
        approvals=list(r.approvals), expires_at=r.expires_at, executed_at=r.executed_at, result=r.result, parent_action_id=r.parent_action_id,
    )


def case_out(db: Session, r: CaseRow) -> Case:
    summary = case_summary(db, r)
    timeline = db.execute(
        select(CaseEventRow).where(CaseEventRow.tenant_id == r.tenant_id, CaseEventRow.case_id == r.id)
        .order_by(CaseEventRow.seq)
    ).scalars().all()
    actions = db.execute(
        select(ActionRequestRow.id).where(ActionRequestRow.tenant_id == r.tenant_id, ActionRequestRow.case_id == r.id)
        .order_by(ActionRequestRow.created_at)
    ).scalars().all()
    ev_ids = db.execute(
        select(EvidenceRow.id)
        .join(CaseAlertRow, CaseAlertRow.alert_id == EvidenceRow.alert_id)
        .where(CaseAlertRow.tenant_id == r.tenant_id, CaseAlertRow.case_id == r.id, EvidenceRow.tenant_id == r.tenant_id)
        .order_by(EvidenceRow.observed_at)
    ).scalars().all()
    return Case(
        **summary.model_dump(), timeline=[case_event_out(t) for t in timeline], evidence_ids=list(ev_ids),
        action_request_ids=list(actions), closure_reason=r.closure_reason,
    )


def connector_out(r: ConnectorRow, has_indexer_secret: bool = False) -> Connector:
    return Connector(
        id=r.id, tenant_id=r.tenant_id, type=r.type, name=r.name, secret_ref=r.secret_ref,  # type: ignore[arg-type]
        config=_safe_config(r.config), config_version=r.config_version, paused=r.paused, has_indexer_secret=has_indexer_secret,
        health=ConnectorHealth(**({"status": "paused" if r.paused else "healthy"} | {k: v for k, v in r.health.items()} | ({"status": "paused"} if r.paused else {}))),
    )


def _safe_config(config: dict) -> dict:
    from triagepilot.telemetry import redact
    from triagepilot_api.core import pem

    shown = redact({k: v for k, v in config.items() if k != "ca_pem"})
    if config.get("ca_pem"):  # a certificate is never shown back, only a one-line summary (fingerprint and expiry)
        shown["ca_pem"] = pem.summary(str(config["ca_pem"]))
    return shown


def audit_out(r: AuditEventRow, prev_hash: str | None, hash_: str | None) -> AuditEvent:
    """``prev_hash``/``hash`` are the event's link in the audit chain (``audit.with_chain``); both are None while the event is still waiting for the chainer (about a second)."""
    return AuditEvent(
        id=r.id, tenant_id=r.tenant_id, actor=r.actor, action=r.action, resource=r.resource,
        result=r.result, timestamp=r.timestamp, correlation_id=r.correlation_id,  # type: ignore[arg-type]
        source_ip=r.source_ip, details=r.details, prev_hash=prev_hash, hash=hash_, chain_status="chained" if hash_ else "pending",
    )
