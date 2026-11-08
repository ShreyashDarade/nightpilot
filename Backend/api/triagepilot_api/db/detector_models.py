"""Threat-detector tables: per-tenant detector settings, the detectors' state store, their findings, repository scans, notification rules and the agent registry.

Kept apart from ``models.py`` (imported at its end), like the ticketing tables. All are tenant-scoped (RLS on Postgres, migration 0045).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, JSONType, UTCDateTime


def _tid() -> Mapped[str]:
    return mapped_column(String(64), index=True, nullable=False)


class DetectorConfigRow(Base):
    """A tenant's setting of one detector. No row = the registry's default (enabled flag and thresholds). ``config`` is validated against the detector's schema before it is stored."""

    __tablename__ = "detector_configs"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    detector_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    updated_by: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class DetectorStateRow(Base):
    """The detectors' state store (counters, sequences, time windows): one JSON value per (tenant, detector, key), with an optional expiry the sweeper and the readers honour."""

    __tablename__ = "detector_state"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    detector_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONType)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True, index=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class FindingRow(Base):
    """One detector finding: what fired, on which entity, the events that justify it and the threshold that was crossed. It creates or updates an alert (``alert_id``) and may carry a proposed
    response action (``proposed_action_id``)."""

    __tablename__ = "detector_findings"
    __table_args__ = (Index("ix_findings_tenant_time", "tenant_id", "created_at"), Index("ix_findings_detector", "tenant_id", "detector_id", "created_at"),
                      Index("ix_findings_category", "tenant_id", "category", "created_at"))
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    detector_id: Mapped[str] = mapped_column(String(64))
    detector_version: Mapped[str] = mapped_column(String(32))
    category: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(400))
    explanation: Mapped[str] = mapped_column(Text)
    entity: Mapped[dict[str, Any]] = mapped_column(JSONType)  # {kind: host|user|agent|repository, value}
    evidence_event_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    threshold: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    attack_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    fingerprint: Mapped[str] = mapped_column(String(80))
    alert_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    proposed_action_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class ScanRow(Base):
    """A repository scan job (git URL or uploaded archive): queued -> fetching -> scanning -> completed | failed. The findings are kept with the scan."""

    __tablename__ = "repo_scans"
    __table_args__ = (Index("ix_scans_tenant_time", "tenant_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    source: Mapped[dict[str, Any]] = mapped_column(JSONType)  # {kind: git|archive, value, commit}
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[dict[str, int]] = mapped_column(JSONType, default=dict)
    malicious_packages_db_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    archive_ref: Mapped[str | None] = mapped_column(String(400), nullable=True)  # blob reference of an uploaded archive (never executed)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class NotificationRuleRow(Base):
    """Routes findings (by detector category, minimum severity, detector ids) to an existing notification channel: the endpoint that triggers when the activity is detected."""

    __tablename__ = "notification_rules"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_notification_rules_name"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    name: Mapped[str] = mapped_column(String(200))
    match: Mapped[dict[str, Any]] = mapped_column(JSONType)  # {categories: [...], min_severity, detector_ids: [...]}
    channel_id: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_fired_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AgentRow(Base):
    """The agent registry: an AI agent (TriagePilot's own or an external one) with what it may do and where it may connect. A finding of the ai_agent detectors is judged against it."""

    __tablename__ = "agents"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_agents_name"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(16))  # triagepilot | external
    allowed_actions: Mapped[list[str]] = mapped_column(JSONType, default=list)
    allowed_egress: Mapped[list[str]] = mapped_column(JSONType, default=list)
    decoys: Mapped[bool] = mapped_column(Boolean, default=False)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    disabled_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AgentCollectorRow(Base):
    """The last heartbeat of an agent-telemetry collector (``triagepilot.connectors.agent_collector``): what it reads, how fresh each producer is and whether its deliveries succeed.
    One row per (tenant, collector); the AI agent safety page reads it. Written only by ``POST /v1/agents/collector/heartbeat``."""

    __tablename__ = "agent_collectors"
    tenant_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    collector_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    version: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime)
    ship_state: Mapped[str] = mapped_column(String(16), default="idle")  # idle | ok | retrying | auth_failed | forbidden
    last_ship_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    queue_depth: Mapped[int] = mapped_column(Integer, default=0)
    shipped_total: Mapped[int] = mapped_column(Integer, default=0)
    sources: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)  # [{name, state, last_event_at, events_total, errors_total, last_error}]


DETECTOR_TABLES = ("detector_configs", "detector_state", "detector_findings", "repo_scans", "notification_rules", "agents", "agent_collectors")
