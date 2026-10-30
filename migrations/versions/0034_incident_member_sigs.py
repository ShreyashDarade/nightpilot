"""incidents.member_sigs: per-member signature of what the chain scorer reads, so a repeat occurrence that changes none of it patches the incident without rescoring it

Revision ID: 0034
Revises: 0033
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0034'
down_revision = '0033'
branch_labels = None
depends_on = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql')


def upgrade() -> None:
    op.add_column('incidents', sa.Column('member_sigs', _JSON, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('incidents') as batch:
        batch.drop_column('member_sigs')
