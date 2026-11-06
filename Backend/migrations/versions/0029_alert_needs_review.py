"""alerts.needs_review + a partial index: the review queue becomes a SQL filter (it loaded every open alert and filtered in Python)

Revision ID: 0029
Revises: 0028
"""
import sqlalchemy as sa
from alembic import op

revision = '0029'
down_revision = '0028'
branch_labels = None
depends_on = None

TAG = "route:human_review"


def upgrade() -> None:
    op.add_column('alerts', sa.Column('needs_review', sa.Boolean(), nullable=False, server_default=sa.false()))
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(sa.text("UPDATE alerts SET needs_review = true WHERE (score->'reason_codes') @> to_jsonb(CAST(:tag AS text))").bindparams(tag=TAG))
        op.create_index('ix_alerts_review', 'alerts', ['tenant_id', 'last_seen', 'id'], postgresql_where=sa.text("needs_review AND status <> 'closed'"))
    else:
        op.execute(sa.text("UPDATE alerts SET needs_review = 1 WHERE EXISTS (SELECT 1 FROM json_each(alerts.score, '$.reason_codes') j WHERE j.value = :tag)").bindparams(tag=TAG))
        op.create_index('ix_alerts_review', 'alerts', ['tenant_id', 'last_seen', 'id'])


def downgrade() -> None:
    op.drop_index('ix_alerts_review', table_name='alerts')
    with op.batch_alter_table('alerts') as batch:
        batch.drop_column('needs_review')
