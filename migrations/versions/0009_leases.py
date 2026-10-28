"""leases: singleton background job ownership (report scheduler)

Revision ID: 0009
Revises: 0008
"""
import sqlalchemy as sa
from alembic import op

revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'leases',
        sa.Column('name', sa.String(length=64), nullable=False),
        sa.Column('holder', sa.String(length=200), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('acquired_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('name'),
    )
    if op.get_bind().dialect.name == "postgresql":  # global (not tenant-scoped, no RLS); the runtime role needs access
        op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON leases TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('leases')
