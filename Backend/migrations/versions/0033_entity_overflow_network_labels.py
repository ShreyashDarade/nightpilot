"""alerts.entity_overflow (entities refused past the per-alert cap) and tenant_policy.network_labels (+ its version): source-address labels for the spray signal

Revision ID: 0033
Revises: 0032
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0033'
down_revision = '0032'
branch_labels = None
depends_on = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql')


def upgrade() -> None:
    op.add_column('alerts', sa.Column('entity_overflow', _JSON, nullable=True))
    op.add_column('tenant_policy', sa.Column('network_labels', _JSON, nullable=True))
    op.add_column('tenant_policy', sa.Column('network_labels_version', sa.Integer(), nullable=False, server_default='0'))
    op.add_column('tenant_policy', sa.Column('network_labels_updated_by', sa.String(length=64), nullable=True))
    op.add_column('tenant_policy', sa.Column('network_labels_updated_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('tenant_policy') as batch:
        batch.drop_column('network_labels_updated_at')
        batch.drop_column('network_labels_updated_by')
        batch.drop_column('network_labels_version')
        batch.drop_column('network_labels')
    with op.batch_alter_table('alerts') as batch:
        batch.drop_column('entity_overflow')
