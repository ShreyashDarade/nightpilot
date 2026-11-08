"""platform_status: facts about the platform that a sidecar records and the API only reads

One row per key (a global table, no tenant). The first key is ``walg_base_backup``, written by the WAL-G base-backup sidecar after each run with the OWNER database role::

    INSERT INTO platform_status (key, value, updated_at) VALUES ('walg_base_backup', :'patch'::jsonb, now())
    ON CONFLICT (key) DO UPDATE SET value = platform_status.value || EXCLUDED.value, updated_at = now();

with ``patch`` = {"last_run_at": ISO, "last_run_succeeded": true, "last_success_at": ISO, "duration_s": N, "backup_name": "..."} after a success and
{"last_run_at": ISO, "last_run_succeeded": false} after a failure (the merge keeps the last success time). The API role gets SELECT only: a compromised API cannot invent a backup.
GET /v1/admin/platform-status reads it. Additive; nothing is backfilled (no row = "not reported").

Revision ID: 0051
Revises: 0050
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0051'
down_revision = '0050'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'platform_status',
        sa.Column('key', sa.String(length=64), nullable=False),
        sa.Column('value', sa.JSON().with_variant(postgresql.JSONB(), 'postgresql'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('key'),
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("GRANT SELECT ON platform_status TO triagepilot_app")  # read only: the owner role (the sidecar) writes


def downgrade() -> None:
    op.drop_table('platform_status')
