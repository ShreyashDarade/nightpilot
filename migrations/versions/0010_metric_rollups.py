"""metric_rollups + rollup_state: incremental per-tenant 15-minute metric buckets for soc-metrics

Revision ID: 0010
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql')


def upgrade() -> None:
    op.create_table(
        'metric_rollups',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('bucket_start', sa.DateTime(timezone=True), nullable=False),
        sa.Column('data', _JSON, nullable=False),
        sa.PrimaryKeyConstraint('tenant_id', 'bucket_start'),
    )
    op.create_table(
        'rollup_state',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('complete', sa.Boolean(), nullable=False),
        sa.Column('built_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('tenant_id'),
    )
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in ("metric_rollups", "rollup_state"):
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = current_setting('app.tenant_id', true)) "
            f"WITH CHECK (tenant_id = current_setting('app.tenant_id', true))"
        )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON metric_rollups, rollup_state TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('rollup_state')
    op.drop_table('metric_rollups')
