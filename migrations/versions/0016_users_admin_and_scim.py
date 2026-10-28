"""memberships.status + scim_external_id (per-tenant user state), scim_tokens (RLS)

Revision ID: 0016
Revises: 0015
"""
import sqlalchemy as sa
from alembic import op

revision = '0016'
down_revision = '0015'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('memberships', sa.Column('status', sa.String(length=16), nullable=False, server_default='active'))
    op.add_column('memberships', sa.Column('scim_external_id', sa.String(length=300), nullable=True))
    op.create_table(
        'scim_tokens',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('last4', sa.String(length=8), nullable=False),
        sa.Column('default_role', sa.String(length=32), nullable=False),
        sa.Column('allow_admin', sa.Boolean(), nullable=False),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_scim_tokens_tenant_id', 'scim_tokens', ['tenant_id'])
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE scim_tokens ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scim_tokens FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON scim_tokens")
    op.execute("CREATE POLICY tenant_isolation ON scim_tokens USING (tenant_id = current_setting('app.tenant_id', true)) "
               "WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON scim_tokens TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('scim_tokens')
    op.drop_column('memberships', 'scim_external_id')
    op.drop_column('memberships', 'status')
