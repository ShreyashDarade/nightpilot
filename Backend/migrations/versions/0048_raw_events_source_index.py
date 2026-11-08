"""raw_events (tenant_id, source, received_at) index: the connector list's per-source figures read it instead of scanning the tenant's raw events

Additive. On PostgreSQL the index is built CONCURRENTLY (outside the migration's transaction), so ingest keeps writing while it is built.

Revision ID: 0048
Revises: 0047
"""
from alembic import op

revision = '0048'
down_revision = '0047'
branch_labels = None
depends_on = None

_NAME = "ix_raw_events_tenant_source_time"


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            op.execute(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {_NAME} ON raw_events (tenant_id, source, received_at)")
    else:
        op.create_index(_NAME, 'raw_events', ['tenant_id', 'source', 'received_at'])


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {_NAME}")
    else:
        op.drop_index(_NAME, table_name='raw_events')
