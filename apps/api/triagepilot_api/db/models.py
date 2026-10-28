"""ORM tables. Every tenant-owned table carries ``tenant_id`` (indexed) and, on Postgres, an RLS policy."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, JSONType, UTCDateTime


class AppendOnlyError(Exception):
    pass


def _tid() -> Mapped[str]:
    return mapped_column(String(64), index=True, nullable=False)


# ------------------------------------------------------------------ global (not RLS-scoped)


class TenantRow(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    parent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    region: Mapped[str] = mapped_column(String(32), default="ap-south-1")
    status: Mapped[str] = mapped_column(String(16), default="active")


class UserRow(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    display_name: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(300))
    default_tenant_id: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="active")
    is_platform: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")  # platform operator flag


class MembershipRow(Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("user_id", "tenant_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    role: Mapped[str] = mapped_column(String(32))


# ------------------------------------------------------------------ tenant owned


class ConnectorRow(Base):
    __tablename__ = "connectors"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    type: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(200))
    secret_ref: Mapped[str | None] = mapped_column(String(300), nullable=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    config_version: Mapped[int] = mapped_column(Integer, default=1)
    paused: Mapped[bool] = mapped_column(Boolean, default=False)
    health: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class IdempotencyRow(Base):
    __tablename__ = "idempotency_keys"
    __table_args__ = (UniqueConstraint("tenant_id", "scope", "key"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    scope: Mapped[str] = mapped_column(String(64))
    key: Mapped[str] = mapped_column(String(128))
    request_hash: Mapped[str] = mapped_column(String(64))
    status_code: Mapped[int] = mapped_column(Integer)
    response: Mapped[dict[str, Any]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class RawEventRow(Base):
    __tablename__ = "raw_events"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    source: Mapped[str] = mapped_column(String(32))
    received_at: Mapped[datetime] = mapped_column(UTCDateTime)
    payload_ref: Mapped[str] = mapped_column(String(200))
    payload_hash: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(Integer)
    parser_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    mapping_status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|mapped|partial|failed
    parse_issues: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    retention_class: Mapped[str] = mapped_column(String(32), default="raw_30d")
    ingest_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class DeadLetterRow(Base):
    __tablename__ = "dead_letters"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    source: Mapped[str] = mapped_column(String(32))
    raw_event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason_code: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str] = mapped_column(Text)  # sanitized, never raw payloads
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    replayed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class AlertRow(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "fingerprint"),
        Index("ix_alerts_tenant_last_seen", "tenant_id", "last_seen"),
    )
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    fingerprint: Mapped[str] = mapped_column(String(80))
    fingerprint_basis: Mapped[str] = mapped_column(String(32), default="stable_fields")
    title: Mapped[str] = mapped_column(String(400))
    priority: Mapped[str] = mapped_column(String(16), index=True)
    risk_score: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(16), default="new", index=True)
    source: Mapped[str] = mapped_column(String(32), index=True)
    primary_entity: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    entities: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    owner_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    case_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    attack_techniques: Mapped[list[str]] = mapped_column(JSONType, default=list)
    score: Mapped[dict[str, Any]] = mapped_column(JSONType)
    priority_override: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    correlation_reasons: Mapped[list[str]] = mapped_column(JSONType, default=list)
    search_text: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class NormalizedEventRow(Base):
    __tablename__ = "normalized_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "dedup_key"),
        Index("ix_events_tenant_time", "tenant_id", "event_time"),
    )
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    raw_event_id: Mapped[str] = mapped_column(String(64), index=True)
    alert_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    source: Mapped[str] = mapped_column(String(32))
    source_event_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    dedup_key: Mapped[str | None] = mapped_column(String(300), nullable=True)
    event_time: Mapped[datetime] = mapped_column(UTCDateTime)
    event_type: Mapped[str] = mapped_column(String(64))
    ocsf_class_uid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity_native: Mapped[str | None] = mapped_column(String(32), nullable=True)
    title: Mapped[str] = mapped_column(String(400))
    entities: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    fields: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    extensions: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    attack_techniques: Mapped[list[str]] = mapped_column(JSONType, default=list)
    schema_version: Mapped[str] = mapped_column(String(16))
    parser_version: Mapped[str] = mapped_column(String(32))
    search_text: Mapped[str] = mapped_column(Text, default="")


class AlertLinkRow(Base):
    __tablename__ = "alert_links"
    __table_args__ = (UniqueConstraint("tenant_id", "alert_id", "other_alert_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    alert_id: Mapped[str] = mapped_column(String(64), index=True)
    other_alert_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_id: Mapped[str] = mapped_column(String(64))
    rule_version: Mapped[str] = mapped_column(String(32))
    link_type: Mapped[str] = mapped_column(String(16))
    provenance: Mapped[str] = mapped_column(String(16))
    reasons: Mapped[list[str]] = mapped_column(JSONType, default=list)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    unlinked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class EvidenceRow(Base):
    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("tenant_id", "source_type", "source_ref"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    source_type: Mapped[str] = mapped_column(String(24))
    source_ref: Mapped[str] = mapped_column(String(200))
    title: Mapped[str] = mapped_column(String(400))
    snippet: Mapped[str] = mapped_column(Text)
    fields: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    hash: Mapped[str] = mapped_column(String(64))
    raw_event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    alert_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    access_label: Mapped[str] = mapped_column(String(32), default="default")
    provenance: Mapped[str] = mapped_column(String(24), default="observed")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class RunEvidenceRow(Base):
    """Which evidence a run saw (its citable set)."""

    __tablename__ = "run_evidence"
    __table_args__ = (UniqueConstraint("run_id", "evidence_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    run_id: Mapped[str] = mapped_column(String(64), index=True)
    evidence_id: Mapped[str] = mapped_column(String(64))


class InvestigationRunRow(Base):
    __tablename__ = "investigation_runs"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    alert_id: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(16), index=True)
    template: Mapped[str] = mapped_column(String(64))
    requested_by: Mapped[str] = mapped_column(String(64))
    model_policy: Mapped[str] = mapped_column(String(32))
    prompt_version: Mapped[str] = mapped_column(String(64), default="")
    retrieval_version: Mapped[str] = mapped_column(String(64), default="")
    budget: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    usage: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    correlation_id: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class RunFeedbackRow(Base):
    __tablename__ = "run_feedback"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    run_id: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[str] = mapped_column(String(64))
    rating: Mapped[str] = mapped_column(String(16))
    categories: Mapped[list[str]] = mapped_column(JSONType, default=list)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    prompt_version: Mapped[str] = mapped_column(String(64), default="")
    model_policy: Mapped[str] = mapped_column(String(32), default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class CaseRow(Base):
    __tablename__ = "cases"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    title: Mapped[str] = mapped_column(String(400))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), index=True)
    owner_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sla_due_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSONType, default=list)
    closure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(Integer, default=1)  # optimistic concurrency
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class CaseAlertRow(Base):
    __tablename__ = "case_alerts"
    __table_args__ = (UniqueConstraint("case_id", "alert_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    case_id: Mapped[str] = mapped_column(String(64), index=True)
    alert_id: Mapped[str] = mapped_column(String(64), index=True)


class CaseEventRow(Base):
    """Append-only case timeline (FR-011)."""

    __tablename__ = "case_events"
    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(64), unique=True)
    tenant_id: Mapped[str] = _tid()
    case_id: Mapped[str] = mapped_column(String(64), index=True)
    event_type: Mapped[str] = mapped_column(String(48))
    actor: Mapped[str] = mapped_column(String(64))
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime)
    before: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    after: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class ActionRequestRow(Base):
    __tablename__ = "action_requests"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    case_id: Mapped[str] = mapped_column(String(64), index=True)
    action_type: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(300))
    rationale: Mapped[str] = mapped_column(Text)
    evidence_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    risk_level: Mapped[str] = mapped_column(String(16))
    expected_effect: Mapped[str] = mapped_column(Text)
    rollback: Mapped[str | None] = mapped_column(Text, nullable=True)
    proposed_by: Mapped[str] = mapped_column(String(64))
    from_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    policy_version: Mapped[str] = mapped_column(String(48))
    required_approvals: Mapped[int] = mapped_column(Integer, default=1)
    approvals: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    executed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    execution_key: Mapped[str] = mapped_column(String(64))  # idempotency key sent to the connector
    version: Mapped[int] = mapped_column(Integer, default=1)  # optimistic concurrency
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AssetRow(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("tenant_id", "kind", "value"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    kind: Mapped[str] = mapped_column(String(16))  # host | user
    value: Mapped[str] = mapped_column(String(300))
    criticality: Mapped[int] = mapped_column(Integer, default=50)
    labels: Mapped[list[str]] = mapped_column(JSONType, default=list)
    owner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="cmdb")
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class KnowledgeDocRow(Base):
    """Runbooks / approved case notes. ``tenant_id == 'global'`` is visible to every tenant."""

    __tablename__ = "knowledge_docs"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    title: Mapped[str] = mapped_column(String(300))
    text: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(32), default="runbook")
    doc_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSONType, default=dict)


class AuditEventRow(Base):
    """Append-only, hash-chained per tenant (FR-013)."""

    __tablename__ = "audit_events"
    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(64), unique=True)
    tenant_id: Mapped[str] = _tid()
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64), index=True)
    resource: Mapped[str] = mapped_column(String(200), index=True)
    result: Mapped[str] = mapped_column(String(16))
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    correlation_id: Mapped[str] = mapped_column(String(64))
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hash: Mapped[str] = mapped_column(String(64))


class AuditHeadRow(Base):
    __tablename__ = "audit_heads"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_hash: Mapped[str] = mapped_column(String(64))
    count: Mapped[int] = mapped_column(Integer, default=0)


class IncidentRow(Base):
    """Connected component of correlated alerts, scored by the deterministic chain scorer (Phase 1.5)."""

    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open | merged | closed
    merged_into: Mapped[str | None] = mapped_column(String(64), nullable=True)
    title: Mapped[str] = mapped_column(String(400))
    priority: Mapped[str] = mapped_column(String(16), index=True)
    score: Mapped[float] = mapped_column(Float)
    stage_reached: Mapped[str | None] = mapped_column(String(32), nullable=True)
    stages_seen: Mapped[list[str]] = mapped_column(JSONType, default=list)
    alert_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    entities: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    edges: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    paged: Mapped[bool] = mapped_column(Boolean, default=False)
    forced_by_rule: Mapped[str | None] = mapped_column(String(128), nullable=True)
    score_detail: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # full IncidentScore (reproducible)
    score_history: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class PageRow(Base):
    __tablename__ = "pages"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    incident_id: Mapped[str] = mapped_column(String(64), index=True)
    priority: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    sla_due_at: Mapped[datetime] = mapped_column(UTCDateTime)
    acked_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    acked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    ack_note: Mapped[str | None] = mapped_column(Text, nullable=True)


class DecoyRow(Base):
    __tablename__ = "decoys"
    __table_args__ = (UniqueConstraint("tenant_id", "marker"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(200))
    placement: Mapped[str] = mapped_column(String(400))
    marker: Mapped[str] = mapped_column(String(128))  # fake, self-describing token; matched in ingested payloads
    status: Mapped[str] = mapped_column(String(16), default="armed", index=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    tripped_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    tripped_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    alert_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AgentIdentityRow(Base):
    __tablename__ = "agent_identities"
    __table_args__ = (UniqueConstraint("tenant_id", "name"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(24))
    owner: Mapped[str] = mapped_column(String(200))
    declared_purpose: Mapped[str] = mapped_column(Text)
    allowed_scopes: Mapped[list[str]] = mapped_column(JSONType, default=list)
    aliases: Mapped[list[str]] = mapped_column(JSONType, default=list)  # canonical names this identity is known by (authoritative inventory)
    status: Mapped[str] = mapped_column(String(16), default="ok")
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AgentViolationRow(Base):
    __tablename__ = "agent_violations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    identity_id: Mapped[str] = mapped_column(String(64), index=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime)
    action: Mapped[str] = mapped_column(String(200))
    resource: Mapped[str] = mapped_column(String(400))
    expected_scope: Mapped[str] = mapped_column(Text)
    alert_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class KillSwitchRow(Base):
    """Platform-level operator control (not tenant RLS-scoped; written only via the platform endpoints)."""

    __tablename__ = "kill_switches"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scope: Mapped[str] = mapped_column(String(16))  # all | tenant
    tenant_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    engaged: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    reason: Mapped[str] = mapped_column(Text)
    engaged_by: Mapped[str] = mapped_column(String(64))
    engaged_at: Mapped[datetime] = mapped_column(UTCDateTime)
    runs_stopped: Mapped[int] = mapped_column(Integer, default=0)
    released_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    released_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    release_reason: Mapped[str | None] = mapped_column(Text, nullable=True)


def _forbid(*_: Any, **__: Any) -> None:
    raise AppendOnlyError("this table is append-only")


for _model in (AuditEventRow, CaseEventRow):
    event.listen(_model, "before_update", _forbid)
    event.listen(_model, "before_delete", _forbid)

TENANT_SCOPED_TABLES = [
    t.__tablename__
    for t in (
        ConnectorRow, IdempotencyRow, RawEventRow, DeadLetterRow, AlertRow, NormalizedEventRow, AlertLinkRow,
        EvidenceRow, RunEvidenceRow, InvestigationRunRow, RunFeedbackRow, CaseRow, CaseAlertRow, CaseEventRow,
        ActionRequestRow, AssetRow, KnowledgeDocRow, AuditEventRow, AuditHeadRow, IncidentRow, PageRow, DecoyRow,
        AgentIdentityRow, AgentViolationRow,
    )
]
