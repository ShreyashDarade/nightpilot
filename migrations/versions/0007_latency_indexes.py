"""Composite indexes for the hot tenant-scoped filters and sorts (latency work)

Revision ID: 0007
Revises: 0006
"""
from alembic import op

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None

_INDEXES = [
    ("ix_alerts_tenant_risk", "alerts", ["tenant_id", "risk_score", "last_seen", "id"]),
    ("ix_alerts_tenant_status_risk", "alerts", ["tenant_id", "status", "risk_score"]),
    ("ix_alerts_tenant_priority_risk", "alerts", ["tenant_id", "priority", "risk_score"]),
    ("ix_alerts_tenant_first_seen", "alerts", ["tenant_id", "first_seen"]),
    ("ix_events_tenant_alert", "normalized_events", ["tenant_id", "alert_id"]),
    ("ix_events_tenant_type_time", "normalized_events", ["tenant_id", "event_type", "event_time"]),
    ("ix_runs_tenant_alert_created", "investigation_runs", ["tenant_id", "alert_id", "created_at"]),
    ("ix_runs_tenant_created", "investigation_runs", ["tenant_id", "created_at"]),
    ("ix_cases_tenant_status", "cases", ["tenant_id", "status"]),
    ("ix_actions_tenant_status", "action_requests", ["tenant_id", "status"]),
    ("ix_audit_tenant_ts", "audit_events", ["tenant_id", "timestamp"]),
    ("ix_audit_tenant_action_ts", "audit_events", ["tenant_id", "action", "timestamp"]),
]


def upgrade() -> None:
    for name, table, cols in _INDEXES:
        op.create_index(name, table, cols)


def downgrade() -> None:
    for name, table, _ in reversed(_INDEXES):
        op.drop_index(name, table_name=table)
