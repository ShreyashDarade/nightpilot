"""incidents.input_sig: signature of the inputs of the last scoring, so an unchanged component is not recomputed on every ingest batch

Revision ID: 0030
Revises: 0029
"""
import sqlalchemy as sa
from alembic import op

revision = '0030'
down_revision = '0029'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('incidents', sa.Column('input_sig', sa.String(length=40), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('incidents') as batch:
        batch.drop_column('input_sig')
