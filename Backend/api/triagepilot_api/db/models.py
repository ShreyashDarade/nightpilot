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
    text,
)
from sqlalchemy import false as sa_false
from sqlalchemy.orm import Mapped, defer, mapped_column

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
    __table_args__ = (UniqueConstraint("oidc_issuer", "oidc_subject"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    display_name: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(300), default="!")  # "!" = no local password (OIDC/SCIM users): never verifies
    default_tenant_id: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="active")
    is_platform: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")  # platform operator flag
    source: Mapped[str] = mapped_column(String(8), default="local", server_default="local")  # local | oidc | scim
    oidc_issuer: Mapped[str | None] = mapped_column(String(300), nullable=True)
    oidc_subject: Mapped[str | None] = mapped_column(String(300), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class AuthSessionRow(Base):
    """A server-side login session: the refresh token family. The access JWT carries its id (``sid``); revoking it ends the session
    before the 15 minute access token expires. Global table (a session spans the user's tenants)."""

    __tablename__ = "auth_sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    tenant_id: Mapped[str] = mapped_column(String(64))  # the active tenant (changes on switch-tenant)
    method: Mapped[str] = mapped_column(String(8))  # local | oidc
    refresh_hash: Mapped[str] = mapped_column(String(64))  # sha256 of the CURRENT refresh token (the token itself is never stored)
    prev_refresh_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)  # the one before: replaying it = token theft
    rotated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    auth_time: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)  # when the user last really authenticated (IdP auth_time)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_used_at: Mapped[datetime] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)  # absolute lifetime
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)  # the User-Agent the client sent at sign-in (cleaned, at most 256 characters); null for older sessions


class MembershipRow(Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("user_id", "tenant_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    role: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="active", server_default="active")  # per tenant: an admin of one tenant never disables a shared user elsewhere
    scim_external_id: Mapped[str | None] = mapped_column(String(300), nullable=True)  # the IdP's externalId for this user in THIS tenant


# ------------------------------------------------------------------ tenant owned


class ScimTokenRow(Base):
    """A SCIM bearer token for one tenant. Only the SHA-256 of the secret is stored; the full token (``scim_<id>.<secret>``) is shown once.
    Tenant scoped (RLS): the token id in the bearer string tells the API which tenant to open before the secret is checked."""

    __tablename__ = "scim_tokens"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    name: Mapped[str] = mapped_column(String(100), default="")
    token_hash: Mapped[str] = mapped_column(String(64))
    last4: Mapped[str] = mapped_column(String(8))
    default_role: Mapped[str] = mapped_column(String(32), default="analyst_l1")  # role of a SCIM-created user that arrives without a group/role
    allow_admin: Mapped[bool] = mapped_column(Boolean, default=False)  # may this token grant the admin role? (off unless the admin opts in)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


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


class ConnectorStateRow(Base):
    """Runtime state of a pull connector (one row per connector): the cursor, retry/backoff bookkeeping and the last outcome."""

    __tablename__ = "connector_state"
    connector_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    cursor: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # {"ts": iso|null, "sort": [..]|null}
    next_attempt_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    blocked_config_version: Mapped[int | None] = mapped_column(Integer, nullable=True)  # auth failed at this config version: wait for a credential change
    last_poll_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_error_category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    events_total: Mapped[int] = mapped_column(Integer, default=0)
    rejects_total: Mapped[int] = mapped_column(Integer, default=0)


class ConnectorJobRow(Base):
    """A backfill job: re-read an explicit time window from the source (never moves the live cursor)."""

    __tablename__ = "connector_jobs"
    __table_args__ = (Index("ix_connector_jobs_conn", "tenant_id", "connector_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    connector_id: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16), default="backfill")
    window_from: Mapped[datetime] = mapped_column(UTCDateTime)
    window_to: Mapped[datetime] = mapped_column(UTCDateTime)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued | running | succeeded | failed
    progress: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # {pages, fetched, accepted, duplicates, rejected}
    error_category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class NotificationChannelRow(Base):
    """Where alerts/pages/approvals are pushed: a signed webhook, an e-mail (SMTP) recipient list or a Slack-compatible incoming webhook."""

    __tablename__ = "notification_channels"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    kind: Mapped[str] = mapped_column(String(16))  # webhook | email | slack
    name: Mapped[str] = mapped_column(String(200))
    config: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # non-secret settings only
    secret_ref: Mapped[str | None] = mapped_column(String(300), nullable=True)  # webhook signing secret | slack webhook URL | SMTP password
    events: Mapped[list[str]] = mapped_column(JSONType, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_delivery: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # {at, status, http_status?, error_category?}
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class NotificationDeliveryRow(Base):
    """One attempt series to one channel for one event (transactional outbox: written in the same transaction as the thing that happened)."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (UniqueConstraint("channel_id", "dedup_key"), Index("ix_notif_due", "status", "next_attempt_at"),
                      Index("ix_notif_tenant_created", "tenant_id", "created_at"))
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    channel_id: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    event: Mapped[str] = mapped_column(String(32))
    dedup_key: Mapped[str] = mapped_column(String(200))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType)  # what is sent: ids, titles, priorities; never raw evidence
    status: Mapped[str] = mapped_column(String(12), default="queued")  # queued | retrying | delivered | dead
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error_category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class AuditSinkRow(Base):
    """The tenant's external audit sink (one row): where the hash-chained audit log is shipped, and how far it got."""

    __tablename__ = "audit_sinks"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), default="none")  # none | syslog | s3
    config: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # non-secret settings only
    secret_ref: Mapped[str | None] = mapped_column(String(300), nullable=True)  # S3 secret access key
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    shipped_pos: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), default=0)  # highest chain position the sink has acknowledged (the watermark: chain order, not seq)
    shipped_seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), default=0)  # seq of the event at shipped_pos (informational)
    shipped_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)  # hash of that event (the next batch must chain from it)
    last_shipped_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_error_category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    chain_error: Mapped[str | None] = mapped_column(String(64), nullable=True)  # set when the local chain does not continue from what was shipped: shipping stops
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class TenantPolicyRow(Base):
    """Per-tenant scoring options: which opt-in rule packs are enabled (default none). The base policy is global; packs only ADD forced rules."""

    __tablename__ = "tenant_policy"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_packs: Mapped[list[str]] = mapped_column(JSONType, default=list)
    portal_comments: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")  # may customer_viewer users comment on their cases?
    network_labels: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONType, nullable=True)  # [{cidr, label, note?, expires_at?}]: source addresses the spray signal must not count (see network_labels.py)
    network_labels_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    network_labels_updated_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    network_labels_updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class DetectionRuleRow(Base):
    """An imported Sigma rule with its attached test fixtures. ``yaml`` is exactly what was imported (and what export returns)."""

    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("tenant_id", "sigma_id"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    sigma_id: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(300))
    level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="draft")  # draft | testing | production | disabled
    version: Mapped[int] = mapped_column(Integer, default=1)
    techniques: Mapped[list[str]] = mapped_column(JSONType, default=list)
    source: Mapped[str] = mapped_column(String(200), default="imported")
    license: Mapped[str] = mapped_column(String(100), default="unspecified")
    license_basis: Mapped[str | None] = mapped_column(String(24), nullable=True)  # where the licence came from: 'rule_text' (the rule's own license key) | 'import_provenance' (stated at import, or set by an administrator from recorded provenance); null while it is 'unspecified'
    yaml: Mapped[str] = mapped_column(Text)
    fixtures: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)  # [{name, source, expect, event}]
    validation: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # warnings from the validator (errors would have refused the import)
    last_test: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # {passed, at, version, results[]}
    promotion: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # {requested_by, requested_at}
    promoted_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    disabled: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # {by, at, reason, version}: why a production rule was switched off; cleared by the next promotion
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class RetentionPolicyRow(Base):
    """Days to keep each data class for a tenant (absent row = the defaults in retention.DEFAULTS)."""

    __tablename__ = "retention_policy"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    days: Mapped[dict[str, int]] = mapped_column(JSONType, default=dict)
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class RetentionRunRow(Base):
    """One execution of the retention policy: audited, with per-class counts, retryable when it failed."""

    __tablename__ = "retention_runs"
    __table_args__ = (Index("ix_retention_runs_tenant", "tenant_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    trigger: Mapped[str] = mapped_column(String(12), default="schedule")  # schedule | manual | retry
    status: Mapped[str] = mapped_column(String(12), default="queued")  # queued | running | succeeded | failed
    results: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # {class: {deleted, skipped, note?}}
    error_category: Mapped[str | None] = mapped_column(String(48), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    retry_of: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), default="system:retention")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class DataExportRow(Base):
    """A full tenant export: NDJSON files + a manifest with SHA-256 checksums, built in the background."""

    __tablename__ = "data_exports"
    __table_args__ = (Index("ix_data_exports_tenant", "tenant_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    status: Mapped[str] = mapped_column(String(12), default="queued")  # queued | running | ready | failed | expired
    progress: Mapped[int] = mapped_column(Integer, default=0)
    files: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)  # [{name, bytes, sha256, rows}]
    manifest_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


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
    __table_args__ = (Index("ix_raw_events_tenant_source_time", "tenant_id", "source", "received_at"),)  # the connector list's per-source count and newest time (migration 0048)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    source: Mapped[str] = mapped_column(String(32))
    received_at: Mapped[datetime] = mapped_column(UTCDateTime)
    payload_ref: Mapped[str] = mapped_column(String(200))
    payload_hash: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(Integer)
    parser_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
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
        Index("ix_alerts_tenant_risk", "tenant_id", "risk_score", "last_seen", "id"),  # default list order, scanned backwards
        Index("ix_alerts_tenant_status_risk", "tenant_id", "status", "risk_score"),
        Index("ix_alerts_tenant_priority_risk", "tenant_id", "priority", "risk_score"),
        Index("ix_alerts_tenant_first_seen", "tenant_id", "first_seen"),  # overview / metrics windows
        Index("ix_alerts_review", "tenant_id", "last_seen", "id", postgresql_where=text("needs_review AND status <> 'closed'")),  # the review queue (partial on Postgres)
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
    entity_overflow: Mapped[dict[str, int] | None] = mapped_column(JSONType, nullable=True)  # {kind: n}: entity occurrences refused because the alert already holds ENTITY_CAP distinct ones
    score: Mapped[dict[str, Any]] = mapped_column(JSONType)
    needs_review: Mapped[bool] = mapped_column(Boolean, default=False, server_default=sa_false())  # score carries route:human_review (the review queue is a SQL filter on this)
    detection: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # a rule alert: {kind, rule_id, sigma_id, rule_version, level, runtime_version}; NULL for alerts of a SIEM source
    score_inputs: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # asset context + intel matches the CURRENT score used (FR-007: reproduce it later)
    score_state: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # triagepilot.risk_engine.AlertScoreState: scoring a new occurrence is O(1), not O(events)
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
        Index("ix_events_tenant_alert", "tenant_id", "alert_id"),
        Index("ix_events_tenant_type_time", "tenant_id", "event_type", "event_time"),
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
    parser_version: Mapped[str] = mapped_column(String(128))
    search_text: Mapped[str] = mapped_column(Text, default="")


class AlertEntityRow(Base):
    """One row per (alert, entity or technique): the posting table correlation reads candidates from (see triagepilot_api.detection.entity_postings). kind is a letter (h host, u user, i ip, d domain,
    x file hash, t technique); the value is normalized like the correlation facts (lowercase, except ip and technique)."""

    __tablename__ = "alert_entities"
    __table_args__ = (Index("ix_alert_entities_lookup", "tenant_id", "kind", "value", "last_seen", postgresql_with={"fillfactor": 70}), {"postgresql_with": {"fillfactor": 70}})  # every repeat updates last_seen
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(1), primary_key=True)
    value: Mapped[str] = mapped_column(String(300), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime)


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
    __table_args__ = (Index("ix_runs_tenant_alert_created", "tenant_id", "alert_id", "created_at"),
                      Index("ix_runs_tenant_created", "tenant_id", "created_at"))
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
    # what the run actually used: provider/model/settings_version/requested/reason/region, plus totals once finished
    ai_selection: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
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
    __table_args__ = (Index("ix_cases_tenant_status", "tenant_id", "status"),)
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


class CaseTaskRow(Base):
    """A unit of work on a case (FR-011): who has to do what by when, and who finished it. Every change also lands on the case timeline."""

    __tablename__ = "case_tasks"
    __table_args__ = (Index("ix_case_tasks_case", "tenant_id", "case_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    case_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    assignee_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    due_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="open")  # open | done | cancelled
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
    completed_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    completion_note: Mapped[str | None] = mapped_column(Text, nullable=True)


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
    __table_args__ = (Index("ix_actions_tenant_status", "tenant_id", "status"),)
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
    dispatch: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # webhook_action: {connector_id, token_hash, dispatched_at, callback_expires_at, attempts}
    version: Mapped[int] = mapped_column(Integer, default=1)  # optimistic concurrency
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    parent_action_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)  # release_host: the executed isolate_host action it releases


class PlatformStatusRow(Base):
    """Facts about the platform that a SIDECAR records and the API only reads (migration 0051): one row per key, global (no tenant). ``walg_base_backup``: the WAL-G base-backup sidecar's record
    {last_run_at, last_run_succeeded, last_success_at, duration_s, backup_name}. The API role has SELECT only."""

    __tablename__ = "platform_status"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSONType)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class DetectionStatRow(Base):
    """Hourly counters of the rule runtime: ``seen:<event_type>`` = events of that type the runtime looked at, ``hit:<rule id>`` = matches of that rule. Hit rate of a rule over the trailing
    24 hours = its hits / the events of the types it is served by; a rule that fires on a large share of them is FLAGGED (never disabled)."""

    __tablename__ = "detection_stats"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    key: Mapped[str] = mapped_column(String(96), primary_key=True)
    bucket: Mapped[datetime] = mapped_column(UTCDateTime, primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AssetRow(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("tenant_id", "kind", "value"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    kind: Mapped[str] = mapped_column(String(16))  # host | user
    value: Mapped[str] = mapped_column(String(300))
    criticality: Mapped[int | None] = mapped_column(Integer, nullable=True)  # None = unknown (observed, not in CMDB)
    labels: Mapped[list[str]] = mapped_column(JSONType, default=list)
    owner: Mapped[str | None] = mapped_column(String(200), nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="cmdb")
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class KnowledgeDocRow(Base):
    """Runbooks / approved case notes. ``tenant_id == 'global'`` is visible to every tenant."""

    __tablename__ = "knowledge_docs"
    __table_args__ = (UniqueConstraint("tenant_id", "text_sha256", name="uq_knowledge_docs_tenant_sha"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    title: Mapped[str] = mapped_column(String(300))
    text: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(32), default="runbook")
    doc_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSONType, default=dict)
    text_sha256: Mapped[str] = mapped_column(String(64))  # of the UTF-8 text; unique per tenant, so a document is never stored twice
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)  # user id, or system:<tool> for an operator import


class AuditEventRow(Base):
    """Append-only, hash-chained per tenant (FR-013)."""

    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_tenant_ts", "tenant_id", "timestamp"), Index("ix_audit_tenant_action_ts", "tenant_id", "action", "timestamp"))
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
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)  # LEGACY: events written before migration 0037 carry their link here; the chain of record is audit_chain
    hash: Mapped[str | None] = mapped_column(String(64), nullable=True)  # LEGACY (as above); NULL for every event written since: a request only inserts the event and the chainer links it


class AuditHeadRow(Base):
    """The tenant's chain head: the hash of the last chained event and how many events are chained. Written only by the chainer (and by the inline mode's own transaction)."""

    __tablename__ = "audit_heads"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_hash: Mapped[str] = mapped_column(String(64))
    count: Mapped[int] = mapped_column(Integer, default=0)


class AuditChainRow(Base):
    """One link of a tenant's audit hash chain, append-only: ``hash = sha256(prev_hash || canonical_json(event))`` for the event ``event_id``, at position ``pos`` (1-based, gapless per tenant).
    The event rows themselves are never touched after the INSERT; the chain lives here so that a request never needs a lock to write one."""

    __tablename__ = "audit_chain"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    pos: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=False)
    event_id: Mapped[str] = mapped_column(String(64), unique=True)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class AuditPendingRow(Base):
    """An audit event that is stored but not yet in the chain (deleted by the chainer in the transaction that links it). The unchained tail is exactly this table."""

    __tablename__ = "audit_pending"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)


class IncidentRow(Base):
    """Connected component of correlated alerts, scored by the deterministic chain scorer (Phase 1.5)."""

    __tablename__ = "incidents"
    # the console list (open + closed, never merged) in its sort order, so a page is read from the index and not from a scan of every incident the tenant ever had (merged ones accumulate: 85% of the rows after 25 minutes of the gate)
    __table_args__ = (Index("ix_incidents_listing", "tenant_id", text("score DESC"), text("last_seen DESC"), "id", postgresql_where=text("status <> 'merged'"), sqlite_where=text("status <> 'merged'")),)
    input_sig: Mapped[str | None] = mapped_column(String(40), nullable=True)  # hash of everything the chain scorer read at the last scoring (see incidents.chain_signature): an unchanged component is not rescored
    member_sigs: Mapped[dict[str, str] | None] = mapped_column(JSONType, nullable=True)  # alert id -> that member's chain signature: which members changed, without loading the component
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


class HuntRow(Base):
    __tablename__ = "hunts"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    name: Mapped[str] = mapped_column(String(200))
    shared: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    current_version: Mapped[int] = mapped_column(Integer, default=1)


class HuntVersionRow(Base):
    """Immutable saved-hunt versions: old versions stay reproducible (FR-018)."""

    __tablename__ = "hunt_versions"
    __table_args__ = (UniqueConstraint("hunt_id", "version"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    hunt_id: Mapped[str] = mapped_column(String(64), index=True)
    version: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    query: Mapped[dict[str, Any]] = mapped_column(JSONType)
    window_relative: Mapped[str | None] = mapped_column(String(16), nullable=True)
    params: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    techniques: Mapped[list[str]] = mapped_column(JSONType, default=list)
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class HuntExecutionRow(Base):
    __tablename__ = "hunt_executions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    hunt_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    hunt_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    query: Mapped[dict[str, Any]] = mapped_column(JSONType)  # fully resolved
    query_fingerprint: Mapped[str] = mapped_column(String(64))
    executed_by: Mapped[str] = mapped_column(String(64))
    executed_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    total: Mapped[int] = mapped_column(Integer)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    duration_ms: Mapped[int] = mapped_column(Integer)
    rows_scanned: Mapped[int] = mapped_column(Integer)
    groups: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    event_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    related_alert_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)


class VulnerabilityRow(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (UniqueConstraint("tenant_id", "asset_id", "cve_id"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    asset_id: Mapped[str] = mapped_column(String(64), index=True)
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    exploited_status: Mapped[str] = mapped_column(String(24))
    patch_state: Mapped[str] = mapped_column(String(24))
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    summary: Mapped[str] = mapped_column(Text, default="")


class ReportRow(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    type: Mapped[str] = mapped_column(String(24), index=True)
    title: Mapped[str] = mapped_column(String(300))
    params: Mapped[dict[str, Any]] = mapped_column(JSONType)
    status: Mapped[str] = mapped_column(String(16), index=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    schedule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    metrics: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    sections: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    ai_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_summary_verifier: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    narrator_facts: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # exact facts the narrator was given
    ai_selection: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)  # narration model actually used
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class ReportScheduleRow(Base):
    __tablename__ = "report_schedules"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    type: Mapped[str] = mapped_column(String(24))
    title: Mapped[str] = mapped_column(String(300))
    frequency: Mapped[str] = mapped_column(String(16))
    window: Mapped[str] = mapped_column(String(8))
    timezone: Mapped[str] = mapped_column(String(64), default="UTC")
    recipients: Mapped[list[str]] = mapped_column(JSONType, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    next_run_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_report_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AIProviderKeyRow(Base):
    """A tenant's provider API key. Only ciphertext (Fernet, tenant-derived key) and the last 4 characters are stored."""

    __tablename__ = "ai_provider_keys"
    __table_args__ = (UniqueConstraint("tenant_id", "provider"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    provider: Mapped[str] = mapped_column(String(24))
    ciphertext: Mapped[str] = mapped_column(Text)
    key_last4: Mapped[str] = mapped_column(String(8))
    set_by: Mapped[str] = mapped_column(String(64))
    set_at: Mapped[datetime] = mapped_column(UTCDateTime)
    status: Mapped[str] = mapped_column(String(16), default="untested")
    last_tested_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_test_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error_category: Mapped[str | None] = mapped_column(String(32), nullable=True)


class AISettingsRow(Base):
    __tablename__ = "ai_settings"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    settings: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)  # AISettings minus server fields
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AIUsageRow(Base):
    """One metered model call (investigation, report narration or hunt ranking). cost_usd NULL = price unknown, never 0."""

    __tablename__ = "ai_usage"
    __table_args__ = (Index("ix_ai_usage_tenant_ts", "tenant_id", "ts"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = _tid()
    ts: Mapped[datetime] = mapped_column(UTCDateTime)
    purpose: Mapped[str] = mapped_column(String(24))
    provider: Mapped[str] = mapped_column(String(24))
    model: Mapped[str] = mapped_column(String(100))
    input_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)  # NULL = the provider did not report usage (unknown, not 0)
    output_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    degraded: Mapped[bool] = mapped_column(Boolean, default=False)
    reason: Mapped[str | None] = mapped_column(String(256), nullable=True)  # combined gateway reasons: "openai:timeout, deterministic:bad_request"
    settings_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ref: Mapped[str | None] = mapped_column(String(64), nullable=True)  # run id / report id


class LeaseRow(Base):
    """Singleton-job ownership (global, not tenant scoped): one holder at a time, renewed before it expires."""

    __tablename__ = "leases"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    holder: Mapped[str] = mapped_column(String(200))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    acquired_at: Mapped[datetime] = mapped_column(UTCDateTime)


class SecretKeyRow(Base):
    """KMS-provider data keys: only the KMS-WRAPPED key is stored (global table; the plaintext key never touches the database)."""

    __tablename__ = "secret_keys"
    kid: Mapped[str] = mapped_column(String(32), primary_key=True)
    wrapped: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    retired_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class TenantSecretRow(Base):
    """An encrypted tenant secret (connector/sink/notification credentials). ``ref`` is the stable name other rows point at."""

    __tablename__ = "tenant_secrets"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ref: Mapped[str] = mapped_column(String(200), primary_key=True)
    ciphertext: Mapped[str] = mapped_column(Text)
    last4: Mapped[str] = mapped_column(String(8))
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    rotated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class MetricRollupRow(Base):
    """Pre-aggregated metrics for one tenant and one 15-minute UTC bucket (see triagepilot_api.reporting.rollups)."""

    __tablename__ = "metric_rollups"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(UTCDateTime, primary_key=True)
    data: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)


class TenantPartitionRow(Base):
    """The intake-queue partition a tenant is pinned to (global table, no tenant RLS: it is routing metadata, written once per tenant). See triagepilot_api.tenancy.tenant_partitions."""

    __tablename__ = "tenant_partitions"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    partition: Mapped[int] = mapped_column(Integer)
    assigned_at: Mapped[datetime] = mapped_column(UTCDateTime)


class MetricRollupDirtyRow(Base):
    """A write that changed source rows of one rollup bucket: an append-only mark (never updated, so concurrent writers never wait on each other). The rollup flusher
    recomputes the bucket and deletes the marks it covered; a read computes marked buckets live (see triagepilot_api.reporting.rollups)."""

    __tablename__ = "metric_rollup_dirty"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64))
    bucket_start: Mapped[datetime] = mapped_column(UTCDateTime)
    facets: Mapped[str] = mapped_column(String(8))  # letters of rollups.FACETS
    marked_at: Mapped[datetime] = mapped_column(UTCDateTime)
    __table_args__ = (Index("ix_metric_rollup_dirty_tenant_bucket", "tenant_id", "bucket_start"),)


class IncidentDirtyRow(Base):
    """An alert whose incident has not been recomputed since the alert (or one of its links) changed: the intake write turn marks it in the SAME transaction as the alert writes,
    the debounced refresh (triagepilot_api.detection.incident_refresh) drains the marks and recomputes each component once. ``marked_at`` is the EARLIEST unrefreshed touch (an upsert never moves
    it: the debounce and the lag cap run from it); ``link_changed`` is OR-ed (a link was added or changed: the unchanged-component fast path must not be taken); ``routine`` is AND-ed
    (a technique-bearing or high-priority touch makes the seed ordinary for good); ``attempts`` / ``quarantined_at`` isolate a seed whose refresh keeps failing."""

    __tablename__ = "incident_dirty"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    marked_at: Mapped[datetime] = mapped_column(UTCDateTime)
    link_changed: Mapped[bool] = mapped_column(Boolean, default=False)
    routine: Mapped[bool] = mapped_column(Boolean, default=False)
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    quarantined_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    __table_args__ = (Index("ix_incident_dirty_tenant_marked", "tenant_id", "marked_at"),)


class RollupStateRow(Base):
    """Per tenant: have the rollups been built (complete)? Until then metrics are computed live and the first read builds them."""

    __tablename__ = "rollup_state"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    complete: Mapped[bool] = mapped_column(Boolean, default=False)
    built_at: Mapped[datetime] = mapped_column(UTCDateTime)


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


for _model in (AuditEventRow, AuditChainRow, CaseEventRow):
    event.listen(_model, "before_update", _forbid)
    event.listen(_model, "before_delete", _forbid)

TENANT_SCOPED_TABLES = [
    t.__tablename__
    for t in (
        ConnectorRow, IdempotencyRow, RawEventRow, DeadLetterRow, AlertRow, NormalizedEventRow, AlertLinkRow,
        EvidenceRow, RunEvidenceRow, InvestigationRunRow, RunFeedbackRow, CaseRow, CaseAlertRow, CaseEventRow,
        ActionRequestRow, AssetRow, KnowledgeDocRow, AuditEventRow, AuditHeadRow, AuditChainRow, AuditPendingRow, IncidentRow, PageRow, DecoyRow,
        AgentIdentityRow, AgentViolationRow, HuntRow, HuntVersionRow, HuntExecutionRow, VulnerabilityRow, ReportRow,
        ReportScheduleRow, AIProviderKeyRow, AISettingsRow, AIUsageRow, MetricRollupRow, RollupStateRow, TenantSecretRow, ScimTokenRow, ConnectorStateRow, ConnectorJobRow, NotificationChannelRow, NotificationDeliveryRow, AuditSinkRow, TenantPolicyRow, DetectionRuleRow, RetentionPolicyRow, RetentionRunRow, DataExportRow, CaseTaskRow,
    )
]


# Lean loads for list/aggregate paths: skip the wide JSON/Text columns that those responses never read.
LEAN_ALERT = (defer(AlertRow.search_text), defer(AlertRow.score), defer(AlertRow.score_state), defer(AlertRow.score_inputs), defer(AlertRow.entities), defer(AlertRow.correlation_reasons),
              defer(AlertRow.priority_override))
LEAN_ALERT_KEEP_SCORE = (defer(AlertRow.search_text), defer(AlertRow.score_state), defer(AlertRow.entities), defer(AlertRow.correlation_reasons), defer(AlertRow.priority_override))
LEAN_RUN = (defer(InvestigationRunRow.steps), defer(InvestigationRunRow.result), defer(InvestigationRunRow.error))
LEAN_RUN_KEEP_RESULT = (defer(InvestigationRunRow.steps), defer(InvestigationRunRow.error))  # metrics read result.verifier

# Ticketing connector tables (FR-017) live in their own module; importing them here registers them on Base.metadata.
from .detector_models import (  # noqa: E402, F401  (threat detectors; migration 0045)
    AgentCollectorRow,
    AgentRow,
    DetectorConfigRow,
    DetectorStateRow,
    FindingRow,
    NotificationRuleRow,
    ScanRow,
)
from .ticketing_models import TicketAttemptRow, TicketDeliveryRow, TicketLinkRow  # noqa: E402, F401
