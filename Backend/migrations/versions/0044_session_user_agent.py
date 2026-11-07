"""auth_sessions.user_agent: the User-Agent the client sent at sign-in, shown in the user's own session list

Nullable, no default and no backfill: sessions created before this revision show no user agent. Adding a nullable column is a metadata change on PostgreSQL.

Revision ID: 0044
Revises: 0043
"""
import sqlalchemy as sa
from alembic import op

revision = '0044'
down_revision = '0043'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('auth_sessions', schema=None) as batch:
        batch.add_column(sa.Column('user_agent', sa.String(length=256), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('auth_sessions', schema=None) as batch:
        batch.drop_column('user_agent')
