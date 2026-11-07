"""detection_rules.disabled: who switched a production rule off, when, and why

Additive and nullable (NULL for every existing rule). A disabled rule keeps status 'disabled' and its stored alerts keep their rule reference; the runtime only evaluates 'production' rules.

Revision ID: 0043
Revises: 0042
"""
import sqlalchemy as sa
from alembic import op

revision = '0043'
down_revision = '0042'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('detection_rules', schema=None) as batch:
        batch.add_column(sa.Column('disabled', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('detection_rules', schema=None) as batch:
        batch.drop_column('disabled')
