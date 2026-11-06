"""ai_usage token columns become nullable: NULL = the provider reported no usage (unknown), not zero

Revision ID: 0012
Revises: 0011
"""
import sqlalchemy as sa
from alembic import op

revision = '0012'
down_revision = '0011'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('ai_usage', schema=None) as batch_op:
        batch_op.alter_column('input_tokens', existing_type=sa.Integer(), nullable=True)
        batch_op.alter_column('output_tokens', existing_type=sa.Integer(), nullable=True)


def downgrade() -> None:
    op.execute("UPDATE ai_usage SET input_tokens = 0 WHERE input_tokens IS NULL")
    op.execute("UPDATE ai_usage SET output_tokens = 0 WHERE output_tokens IS NULL")
    with op.batch_alter_table('ai_usage', schema=None) as batch_op:
        batch_op.alter_column('input_tokens', existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column('output_tokens', existing_type=sa.Integer(), nullable=False)
