"""incidents: partial index in the console listing order (tenant, score desc, last_seen desc, id) for the non-merged incidents

The list read every incident of the tenant (merged ones are the bulk after a busy hour) and sorted them; with the index a page is read from the index.

Revision ID: 0038
Revises: 0037
"""
import sqlalchemy as sa
from alembic import op

revision = '0038'
down_revision = '0037'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index('ix_incidents_listing', 'incidents', ['tenant_id', sa.text('score DESC'), sa.text('last_seen DESC'), 'id'],
                    postgresql_where=sa.text("status <> 'merged'"), sqlite_where=sa.text("status <> 'merged'"))


def downgrade() -> None:
    op.drop_index('ix_incidents_listing', table_name='incidents')
