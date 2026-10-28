"""secret_keys (KMS-wrapped data keys) + tenant_secrets (encrypted credentials, RLS)

Revision ID: 0015
Revises: 0014
"""
import sqlalchemy as sa
from alembic import op

revision = '0015'
down_revision = '0014'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'secret_keys',
        sa.Column('kid', sa.String(length=32), nullable=False),
        sa.Column('wrapped', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('retired_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('kid'),
    )
    op.create_table(
        'tenant_secrets',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('ref', sa.String(length=200), nullable=False),
        sa.Column('ciphertext', sa.Text(), nullable=False),
        sa.Column('last4', sa.String(length=8), nullable=False),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('rotated_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('tenant_id', 'ref'),
    )
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE tenant_secrets ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_secrets FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON tenant_secrets")
    op.execute("CREATE POLICY tenant_isolation ON tenant_secrets USING (tenant_id = current_setting('app.tenant_id', true)) "
               "WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_secrets, secret_keys TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('tenant_secrets')
    op.drop_table('secret_keys')
