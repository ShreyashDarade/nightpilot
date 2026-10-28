"""connector_state + connector_jobs (pull connectors, backfill), action_requests.dispatch (signed callback)

Revision ID: 0017
Revises: 0016
"""
import sqlalchemy as sa
from alembic import op

revision = '0017'
down_revision = '0016'
branch_labels = None
depends_on = None

_TABLES = ("connector_state", "connector_jobs")


def upgrade() -> None:
    op.create_table(
        'connector_state',
        sa.Column('connector_id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('cursor', sa.JSON(), nullable=False),
        sa.Column('next_attempt_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('consecutive_failures', sa.Integer(), nullable=False),
        sa.Column('blocked_config_version', sa.Integer(), nullable=True),
        sa.Column('last_poll_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_success_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error_category', sa.String(length=32), nullable=True),
        sa.Column('last_error_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('events_total', sa.Integer(), nullable=False),
        sa.Column('rejects_total', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('connector_id'),
    )
    op.create_index('ix_connector_state_tenant_id', 'connector_state', ['tenant_id'])
    op.create_table(
        'connector_jobs',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('connector_id', sa.String(length=64), nullable=False),
        sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('window_from', sa.DateTime(timezone=True), nullable=False),
        sa.Column('window_to', sa.DateTime(timezone=True), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('progress', sa.JSON(), nullable=False),
        sa.Column('error_category', sa.String(length=32), nullable=True),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_connector_jobs_tenant_id', 'connector_jobs', ['tenant_id'])
    op.create_index('ix_connector_jobs_conn', 'connector_jobs', ['tenant_id', 'connector_id', 'created_at'])
    op.add_column('action_requests', sa.Column('dispatch', sa.JSON(), nullable=True))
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
    op.drop_column('action_requests', 'dispatch')
    op.drop_table('connector_jobs')
    op.drop_table('connector_state')
