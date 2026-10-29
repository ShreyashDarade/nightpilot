"""ticket_links, ticket_deliveries, ticket_delivery_attempts (RLS): Jira / ServiceNow ticketing connectors (FR-017)

Revision ID: 0026
Revises: 0025
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0026'
down_revision = '0025'
branch_labels = None
depends_on = None

_TABLES = ("ticket_links", "ticket_deliveries", "ticket_delivery_attempts")
_JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        'ticket_links',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('connector_id', sa.String(length=64), nullable=False),
        sa.Column('case_id', sa.String(length=64), nullable=False),
        sa.Column('system', sa.String(length=16), nullable=False),
        sa.Column('idempotency_key', sa.String(length=80), nullable=False),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('external_id', sa.String(length=128), nullable=True),
        sa.Column('external_key', sa.String(length=128), nullable=True),
        sa.Column('url', sa.String(length=500), nullable=True),
        sa.Column('trigger', sa.String(length=32), nullable=False),
        sa.Column('last_error_category', sa.String(length=32), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'connector_id', 'case_id', name='uq_ticket_links_case'),
    )
    op.create_index('ix_ticket_links_tenant_id', 'ticket_links', ['tenant_id'])
    op.create_index('ix_ticket_links_case', 'ticket_links', ['tenant_id', 'case_id'])
    op.create_table(
        'ticket_deliveries',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('connector_id', sa.String(length=64), nullable=False),
        sa.Column('link_id', sa.String(length=64), nullable=False),
        sa.Column('case_id', sa.String(length=64), nullable=False),
        sa.Column('op', sa.String(length=12), nullable=False),
        sa.Column('trigger', sa.String(length=32), nullable=False),
        sa.Column('dedup_key', sa.String(length=200), nullable=False),
        sa.Column('action_request_id', sa.String(length=64), nullable=True),
        sa.Column('payload', _JSON, nullable=False),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('next_attempt_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('claimed_until', sa.DateTime(timezone=True), nullable=True),
        sa.Column('ambiguous', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('last_http_status', sa.Integer(), nullable=True),
        sa.Column('last_error_category', sa.String(length=32), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('delivered_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('connector_id', 'dedup_key', name='uq_ticket_deliveries_dedup'),
    )
    op.create_index('ix_ticket_deliveries_tenant_id', 'ticket_deliveries', ['tenant_id'])
    op.create_index('ix_ticket_deliveries_connector_id', 'ticket_deliveries', ['connector_id'])
    op.create_index('ix_ticket_deliveries_link_id', 'ticket_deliveries', ['link_id'])
    op.create_index('ix_ticket_deliveries_case_id', 'ticket_deliveries', ['case_id'])
    op.create_index('ix_ticket_due', 'ticket_deliveries', ['status', 'next_attempt_at'])
    op.create_index('ix_ticket_tenant_created', 'ticket_deliveries', ['tenant_id', 'created_at'])
    op.create_table(
        'ticket_delivery_attempts',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('delivery_id', sa.String(length=64), nullable=False),
        sa.Column('attempt', sa.Integer(), nullable=False),
        sa.Column('at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('outcome', sa.String(length=12), nullable=False),
        sa.Column('http_status', sa.Integer(), nullable=True),
        sa.Column('category', sa.String(length=32), nullable=True),
        sa.Column('retry_after_s', sa.Float(), nullable=True),
        sa.Column('duration_ms', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_ticket_delivery_attempts_tenant_id', 'ticket_delivery_attempts', ['tenant_id'])
    op.create_index('ix_ticket_attempts_delivery', 'ticket_delivery_attempts', ['tenant_id', 'delivery_id', 'attempt'])
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in _TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = current_setting('app.tenant_id', true)) "
                   f"WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO triagepilot_app")


def downgrade() -> None:
    for t in reversed(_TABLES):
        op.drop_table(t)
