"""Align the JSON columns added in 0017-0024 with the models: JSONB on Postgres (the models use ``JSON().with_variant(JSONB(), 'postgresql')``; those migrations created plain JSON).

`alembic check` reported them as drift. The conversion rewrites each table once (ACCESS EXCLUSIVE for the duration; all but ``alerts`` are small). SQLite is unchanged.

Revision ID: 0025
Revises: 0024
"""
from alembic import op

revision = '0025'
down_revision = '0024'
branch_labels = None
depends_on = None

_COLUMNS = (
    ("action_requests", "dispatch"), ("alerts", "score_state"), ("audit_sinks", "config"), ("connector_jobs", "progress"), ("connector_state", "cursor"),
    ("data_exports", "files"), ("detection_rules", "techniques"), ("detection_rules", "fixtures"), ("detection_rules", "validation"), ("detection_rules", "last_test"),
    ("detection_rules", "promotion"), ("notification_channels", "config"), ("notification_channels", "events"), ("notification_channels", "last_delivery"),
    ("notification_deliveries", "payload"), ("retention_policy", "days"), ("retention_runs", "results"), ("tenant_policy", "rule_packs"),
)


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for table, col in _COLUMNS:
        op.execute(f'ALTER TABLE {table} ALTER COLUMN {col} TYPE JSONB USING {col}::jsonb')


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for table, col in _COLUMNS:
        op.execute(f'ALTER TABLE {table} ALTER COLUMN {col} TYPE JSON USING {col}::json')
