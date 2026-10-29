"""metric_rollup_dirty: append-only marks of rollup buckets whose source rows changed; a worker recomputes them off the request path

Revision ID: 0031
Revises: 0030
"""
import sqlalchemy as sa
from alembic import op

revision = '0031'
down_revision = '0030'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'metric_rollup_dirty',
        sa.Column('id', sa.String(length=40), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('bucket_start', sa.DateTime(timezone=True), nullable=False),
        sa.Column('facets', sa.String(length=8), nullable=False),
        sa.Column('marked_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_metric_rollup_dirty_tenant_bucket', 'metric_rollup_dirty', ['tenant_id', 'bucket_start'])
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE metric_rollup_dirty ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE metric_rollup_dirty FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON metric_rollup_dirty")
    op.execute("CREATE POLICY tenant_isolation ON metric_rollup_dirty USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON metric_rollup_dirty TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('metric_rollup_dirty')
