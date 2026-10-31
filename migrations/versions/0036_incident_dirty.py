"""incident_dirty: one durable mark per alert whose incident has not been recomputed yet (the debounced incident refresh drains them off the intake write turn)

Revision ID: 0036
Revises: 0035
"""
import sqlalchemy as sa
from alembic import op

revision = '0036'
down_revision = '0035'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'incident_dirty',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('alert_id', sa.String(length=64), nullable=False),
        sa.Column('marked_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('link_changed', sa.Boolean(), nullable=False),
        sa.Column('routine', sa.Boolean(), nullable=False),
        sa.Column('correlation_id', sa.String(length=128), nullable=True),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('quarantined_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('tenant_id', 'alert_id'),
    )
    op.create_index('ix_incident_dirty_tenant_marked', 'incident_dirty', ['tenant_id', 'marked_at'])
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("ALTER TABLE incident_dirty ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE incident_dirty FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON incident_dirty")
    op.execute("CREATE POLICY tenant_isolation ON incident_dirty USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON incident_dirty TO triagepilot_app")


def downgrade() -> None:
    op.drop_table('incident_dirty')
