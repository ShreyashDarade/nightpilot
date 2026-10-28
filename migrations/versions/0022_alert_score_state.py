"""alerts.score_state: incremental score state (O(1) per new occurrence)

Revision ID: 0022
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op

revision = '0022'
down_revision = '0021'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('alerts', sa.Column('score_state', sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column('alerts', 'score_state')
