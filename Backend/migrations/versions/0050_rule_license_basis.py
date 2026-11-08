"""detection_rules.license_basis: where a rule's licence came from

'rule_text' = the rule's own `license` key; 'import_provenance' = stated when the rule was imported or set by an administrator from recorded provenance; null = the licence is 'unspecified'.
Additive (a nullable column). Rules imported before this release that have a licence took it from their own text, so those are marked 'rule_text'; nothing else is guessed.

Revision ID: 0050
Revises: 0049
"""
import sqlalchemy as sa
from alembic import op

revision = '0050'
down_revision = '0049'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('detection_rules', schema=None) as batch:
        batch.add_column(sa.Column('license_basis', sa.String(length=24), nullable=True))
    bind = op.get_bind()
    pg = bind.dialect.name == "postgresql"
    for (tid,) in bind.execute(sa.text("SELECT id FROM tenants")).fetchall():
        if pg:  # row level security is forced on this table: act as the tenant, for this transaction only
            bind.execute(sa.text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tid})
        bind.execute(sa.text("UPDATE detection_rules SET license_basis = 'rule_text' WHERE tenant_id = :t AND license <> 'unspecified' AND license_basis IS NULL"), {"t": tid})


def downgrade() -> None:
    with op.batch_alter_table('detection_rules', schema=None) as batch:
        batch.drop_column('license_basis')
