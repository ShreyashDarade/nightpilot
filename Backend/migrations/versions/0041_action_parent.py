"""action_requests.parent_action_id: a release_host action points at the executed isolate_host action it releases

Nullable, no default and no backfill: every existing action has no parent. Adding a nullable column and an index is a metadata change on PostgreSQL (the index build is the only
cost, on a table of response actions, which is small).

Revision ID: 0041
Revises: 0040
"""
import sqlalchemy as sa
from alembic import op

revision = '0041'
down_revision = '0040'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('action_requests', schema=None) as batch:
        batch.add_column(sa.Column('parent_action_id', sa.String(length=64), nullable=True))
        batch.create_index('ix_action_requests_parent_action_id', ['parent_action_id'])


def downgrade() -> None:
    with op.batch_alter_table('action_requests', schema=None) as batch:
        batch.drop_index('ix_action_requests_parent_action_id')
        batch.drop_column('parent_action_id')
