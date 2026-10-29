"""Ticketing connector tables (FR-017): the case <-> external ticket link, the delivery outbox and one history row per attempt.

Kept apart from ``models.py`` (imported at its end) so the ticketing feature stays one delimited unit. All three are tenant-scoped (RLS on Postgres,
migration 0026)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Float, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, JSONType, UTCDateTime


def _tid() -> Mapped[str]:
    return mapped_column(String(64), index=True, nullable=False)


class TicketLinkRow(Base):
    """One external ticket per (case, ticketing connector). The unique constraint is what makes two concurrent triggers produce ONE ticket."""

    __tablename__ = "ticket_links"
    __table_args__ = (UniqueConstraint("tenant_id", "connector_id", "case_id", name="uq_ticket_links_case"), Index("ix_ticket_links_case", "tenant_id", "case_id"))
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    connector_id: Mapped[str] = mapped_column(String(64))
    case_id: Mapped[str] = mapped_column(String(64))
    system: Mapped[str] = mapped_column(String(16))  # jira | servicenow
    idempotency_key: Mapped[str] = mapped_column(String(80))  # deterministic per (tenant, connector, case): Jira label / ServiceNow correlation_id
    status: Mapped[str] = mapped_column(String(12), default="pending")  # pending | created | failed
    external_id: Mapped[str | None] = mapped_column(String(128), nullable=True)  # Jira issue id | ServiceNow sys_id
    external_key: Mapped[str | None] = mapped_column(String(128), nullable=True)  # Jira key (SEC-12) | ServiceNow number (INC0010001)
    url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    trigger: Mapped[str] = mapped_column(String(32))  # what asked for it first: case.created | case.escalated | action.create_ticket
    last_error_category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class TicketDeliveryRow(Base):
    """One operation for the ticket system (create | comment | close), written in the same transaction as the case change that caused it (outbox)."""

    __tablename__ = "ticket_deliveries"
    __table_args__ = (UniqueConstraint("connector_id", "dedup_key", name="uq_ticket_deliveries_dedup"), Index("ix_ticket_due", "status", "next_attempt_at"),
                      Index("ix_ticket_tenant_created", "tenant_id", "created_at"))
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    connector_id: Mapped[str] = mapped_column(String(64), index=True)
    link_id: Mapped[str] = mapped_column(String(64), index=True)
    case_id: Mapped[str] = mapped_column(String(64), index=True)
    op: Mapped[str] = mapped_column(String(12))  # create | comment | close
    trigger: Mapped[str] = mapped_column(String(32))
    dedup_key: Mapped[str] = mapped_column(String(200))
    action_request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType)  # {title, severity, text}: what is sent; never evidence, never secrets
    status: Mapped[str] = mapped_column(String(12), default="queued")  # queued | retrying | delivered | dead
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    claimed_until: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)  # a sender holds it while talking to the destination
    ambiguous: Mapped[bool] = mapped_column(default=False)  # an earlier create may have landed: look it up before creating again
    last_http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error_category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class TicketAttemptRow(Base):
    """The delivery history: one row per attempt. Status, HTTP status and a sanitized category only (no bodies, no URLs, no credentials)."""

    __tablename__ = "ticket_delivery_attempts"
    __table_args__ = (Index("ix_ticket_attempts_delivery", "tenant_id", "delivery_id", "attempt"),)
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = _tid()
    delivery_id: Mapped[str] = mapped_column(String(64))
    attempt: Mapped[int] = mapped_column(Integer)
    at: Mapped[datetime] = mapped_column(UTCDateTime)
    outcome: Mapped[str] = mapped_column(String(12))  # delivered | adopted | retrying | dead
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    category: Mapped[str | None] = mapped_column(String(32), nullable=True)
    retry_after_s: Mapped[float | None] = mapped_column(Float, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)


TICKETING_TABLES = ("ticket_links", "ticket_deliveries", "ticket_delivery_attempts")
