"""agent_collectors: the heartbeat of the agent-telemetry collector (one row per tenant and collector), tenant-scoped with RLS

Additive: one new table, nothing altered, nothing backfilled.

Revision ID: 0047
Revises: 0046
"""
import sqlalchemy as sa
from alembic import op

revision = '0047'
down_revision = '0046'
branch_labels = None
depends_on = None

_DT = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        'agent_collectors',
        sa.Column('tenant_id', sa.String(length=64), nullable=False), sa.Column('collector_id', sa.String(length=64), nullable=False),
        sa.Column('version', sa.String(length=64), nullable=False), sa.Column('started_at', _DT, nullable=True),
        sa.Column('last_seen_at', _DT, nullable=False), sa.Column('ship_state', sa.String(length=16), nullable=False),
        sa.Column('last_ship_at', _DT, nullable=True), sa.Column('queue_depth', sa.Integer(), nullable=False), sa.Column('shipped_total', sa.Integer(), nullable=False),
        sa.Column('sources', sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint('tenant_id', 'collector_id'),
    )
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE agent_collectors ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE agent_collectors FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON agent_collectors")
    op.execute("CREATE POLICY tenant_isolation ON agent_collectors USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON agent_collectors TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('agent_collectors')
