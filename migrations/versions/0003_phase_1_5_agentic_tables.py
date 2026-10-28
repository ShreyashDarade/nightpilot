"""phase 1.5 agentic tables

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    
    op.create_table('agent_identities',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('kind', sa.String(length=24), nullable=False),
    sa.Column('owner', sa.String(length=200), nullable=False),
    sa.Column('declared_purpose', sa.Text(), nullable=False),
    sa.Column('allowed_scopes', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('aliases', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'name')
    )
    with op.batch_alter_table('agent_identities', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_agent_identities_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('agent_violations',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('identity_id', sa.String(length=64), nullable=False),
    sa.Column('at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('action', sa.String(length=200), nullable=False),
    sa.Column('resource', sa.String(length=400), nullable=False),
    sa.Column('expected_scope', sa.Text(), nullable=False),
    sa.Column('alert_id', sa.String(length=64), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('agent_violations', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_agent_violations_identity_id'), ['identity_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_agent_violations_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('decoys',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('placement', sa.String(length=400), nullable=False),
    sa.Column('marker', sa.String(length=128), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('created_by', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('tripped_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('tripped_by', sa.String(length=200), nullable=True),
    sa.Column('alert_id', sa.String(length=64), nullable=True),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'marker')
    )
    with op.batch_alter_table('decoys', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_decoys_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_decoys_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('incidents',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('merged_into', sa.String(length=64), nullable=True),
    sa.Column('title', sa.String(length=400), nullable=False),
    sa.Column('priority', sa.String(length=16), nullable=False),
    sa.Column('score', sa.Float(), nullable=False),
    sa.Column('stage_reached', sa.String(length=32), nullable=True),
    sa.Column('stages_seen', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('alert_ids', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('entities', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('edges', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('paged', sa.Boolean(), nullable=False),
    sa.Column('forced_by_rule', sa.String(length=128), nullable=True),
    sa.Column('score_detail', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('score_history', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('incidents', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_incidents_priority'), ['priority'], unique=False)
        batch_op.create_index(batch_op.f('ix_incidents_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_incidents_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('kill_switches',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('scope', sa.String(length=16), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=True),
    sa.Column('engaged', sa.Boolean(), nullable=False),
    sa.Column('reason', sa.Text(), nullable=False),
    sa.Column('engaged_by', sa.String(length=64), nullable=False),
    sa.Column('engaged_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('runs_stopped', sa.Integer(), nullable=False),
    sa.Column('released_by', sa.String(length=64), nullable=True),
    sa.Column('released_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('release_reason', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('kill_switches', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_kill_switches_engaged'), ['engaged'], unique=False)

    op.create_table('pages',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('incident_id', sa.String(length=64), nullable=False),
    sa.Column('priority', sa.String(length=16), nullable=False),
    sa.Column('reason', sa.Text(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('sla_due_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('acked_by', sa.String(length=64), nullable=True),
    sa.Column('acked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('ack_note', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('pages', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_pages_incident_id'), ['incident_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_pages_tenant_id'), ['tenant_id'], unique=False)

    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.add_column(sa.Column('is_platform', sa.Boolean(), server_default=sa.false(), nullable=False))

    if op.get_bind().dialect.name != "postgresql":
        return
    # RLS on the tenant-owned Phase 1.5 tables (same policy as 0002); kill_switches is platform-level (no tenant RLS)
    for t in ("incidents", "pages", "decoys", "agent_identities", "agent_violations"):
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = current_setting('app.tenant_id', true)) "
            f"WITH CHECK (tenant_id = current_setting('app.tenant_id', true))"
        )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO triagepilot_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO triagepilot_app")
    for t in ("audit_events", "case_events"):  # re-assert: blanket GRANT above must not restore mutation rights
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {t} FROM triagepilot_app")
    op.execute("REVOKE ALL ON alembic_version FROM triagepilot_app")


def downgrade() -> None:
    
    with op.batch_alter_table('users', schema=None) as batch_op:
        batch_op.drop_column('is_platform')

    with op.batch_alter_table('pages', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_pages_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_pages_incident_id'))

    op.drop_table('pages')
    with op.batch_alter_table('kill_switches', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_kill_switches_engaged'))

    op.drop_table('kill_switches')
    with op.batch_alter_table('incidents', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_incidents_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_incidents_status'))
        batch_op.drop_index(batch_op.f('ix_incidents_priority'))

    op.drop_table('incidents')
    with op.batch_alter_table('decoys', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_decoys_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_decoys_status'))

    op.drop_table('decoys')
    with op.batch_alter_table('agent_violations', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_violations_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_agent_violations_identity_id'))

    op.drop_table('agent_violations')
    with op.batch_alter_table('agent_identities', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_agent_identities_tenant_id'))

    op.drop_table('agent_identities')
    
