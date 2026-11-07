"""rule runtime: alerts.detection (which of the tenant's own rules raised an alert) and detection_stats (hourly counters behind the hit-rate guard)

Both are additive: ``alerts.detection`` is a nullable JSON column (NULL for every existing alert and for every alert that comes from a SIEM source), ``detection_stats`` is a new tenant
table (row level security like every tenant table). Nothing is backfilled: until the runtime has evaluated events there is nothing to count.

Revision ID: 0042
Revises: 0041
"""
import sqlalchemy as sa
from alembic import op

revision = '0042'
down_revision = '0041'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('alerts', schema=None) as batch:
        batch.add_column(sa.Column('detection', sa.JSON(), nullable=True))
    op.create_table(
        'detection_stats',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('key', sa.String(length=96), nullable=False),
        sa.Column('bucket', sa.DateTime(timezone=True), nullable=False),
        sa.Column('count', sa.Integer(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('tenant_id', 'key', 'bucket'),
    )
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE detection_stats ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE detection_stats FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON detection_stats")
    op.execute("CREATE POLICY tenant_isolation ON detection_stats USING (tenant_id = current_setting('app.tenant_id', true)) "
               "WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON detection_stats TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('detection_stats')
    with op.batch_alter_table('alerts', schema=None) as batch:
        batch.drop_column('detection')
