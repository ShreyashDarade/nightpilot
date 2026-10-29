"""detection_rules: imported Sigma rules + fixtures (RLS)

Revision ID: 0023
Revises: 0022
"""
import sqlalchemy as sa
from alembic import op

revision = '0023'
down_revision = '0022'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'detection_rules',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('sigma_id', sa.String(length=64), nullable=False),
        sa.Column('title', sa.String(length=300), nullable=False),
        sa.Column('level', sa.String(length=16), nullable=True),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('techniques', sa.JSON(), nullable=False),
        sa.Column('source', sa.String(length=200), nullable=False),
        sa.Column('license', sa.String(length=100), nullable=False),
        sa.Column('yaml', sa.Text(), nullable=False),
        sa.Column('fixtures', sa.JSON(), nullable=False),
        sa.Column('validation', sa.JSON(), nullable=False),
        sa.Column('last_test', sa.JSON(), nullable=True),
        sa.Column('promotion', sa.JSON(), nullable=True),
        sa.Column('promoted_by', sa.String(length=64), nullable=True),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'sigma_id'),
    )
    op.create_index('ix_detection_rules_tenant_id', 'detection_rules', ['tenant_id'])
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE detection_rules ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE detection_rules FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON detection_rules")
    op.execute("CREATE POLICY tenant_isolation ON detection_rules USING (tenant_id = current_setting('app.tenant_id', true)) "
               "WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON detection_rules TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('detection_rules')
