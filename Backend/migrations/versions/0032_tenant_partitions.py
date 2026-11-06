"""tenant_partitions: the intake-queue partition each tenant is pinned to (distinct tenants on distinct partitions)

Revision ID: 0032
Revises: 0031
"""
import sqlalchemy as sa
from alembic import op

revision = '0032'
down_revision = '0031'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'tenant_partitions',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('partition', sa.Integer(), nullable=False),
        sa.Column('assigned_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('tenant_id'),
    )
    if op.get_bind().dialect.name == "postgresql":  # routing metadata, global like `tenants`: no tenant RLS, the runtime role reads and inserts
        op.execute("GRANT SELECT, INSERT ON tenant_partitions TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('tenant_partitions')
