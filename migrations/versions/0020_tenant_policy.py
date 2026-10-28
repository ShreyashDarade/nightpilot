"""tenant_policy: per-tenant opt-in scoring rule packs (RLS)

Revision ID: 0020
Revises: 0019
"""
import sqlalchemy as sa
from alembic import op

revision = '0020'
down_revision = '0019'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'tenant_policy',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('rule_packs', sa.JSON(), nullable=False),
        sa.Column('updated_by', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('tenant_id'),
    )
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE tenant_policy ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_policy FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON tenant_policy")
    op.execute("CREATE POLICY tenant_isolation ON tenant_policy USING (tenant_id = current_setting('app.tenant_id', true)) "
               "WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_policy TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('tenant_policy')
