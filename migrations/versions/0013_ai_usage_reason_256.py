"""ai_usage.reason 64 -> 256 characters (combined gateway reasons were being cut)

Revision ID: 0013
Revises: 0012
"""
import sqlalchemy as sa
from alembic import op

revision = '0013'
down_revision = '0012'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('ai_usage', schema=None) as batch_op:
        batch_op.alter_column('reason', existing_type=sa.String(length=64), type_=sa.String(length=256), existing_nullable=True)


def downgrade() -> None:
    op.execute("UPDATE ai_usage SET reason = substr(reason, 1, 64) WHERE reason IS NOT NULL AND length(reason) > 64")
    with op.batch_alter_table('ai_usage', schema=None) as batch_op:
        batch_op.alter_column('reason', existing_type=sa.String(length=256), type_=sa.String(length=64), existing_nullable=True)
