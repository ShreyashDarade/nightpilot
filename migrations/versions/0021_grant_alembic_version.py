"""the runtime role may SELECT alembic_version (/readyz reports the migration state)

Revision ID: 0021
Revises: 0020
"""
from alembic import op

revision = '0021'
down_revision = '0020'
branch_labels = None
depends_on = None


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("DO $$ BEGIN IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'triagepilot_app') THEN "
               "GRANT SELECT ON alembic_version TO triagepilot_app; END IF; END $$")


def downgrade() -> None:
    pass
