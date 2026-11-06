"""audit_sinks: external audit log shipping state (RLS)

Revision ID: 0019
Revises: 0018
"""
import sqlalchemy as sa
from alembic import op

revision = '0019'
down_revision = '0018'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'audit_sinks',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('kind', sa.String(length=8), nullable=False),
        sa.Column('config', sa.JSON(), nullable=False),
        sa.Column('secret_ref', sa.String(length=300), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('shipped_seq', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), nullable=False),
        sa.Column('shipped_hash', sa.String(length=64), nullable=True),
        sa.Column('last_shipped_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error_category', sa.String(length=32), nullable=True),
        sa.Column('last_error_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('consecutive_failures', sa.Integer(), nullable=False),
        sa.Column('next_attempt_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('chain_error', sa.String(length=64), nullable=True),
        sa.Column('updated_by', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('tenant_id'),
    )
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE audit_sinks ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_sinks FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON audit_sinks")
    op.execute("CREATE POLICY tenant_isolation ON audit_sinks USING (tenant_id = current_setting('app.tenant_id', true)) "
               "WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON audit_sinks TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('audit_sinks')
