"""phase 2 hunting intel reports

Revision ID: 0004
Revises: 0003
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    
    op.create_table('hunt_executions',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('hunt_id', sa.String(length=64), nullable=True),
    sa.Column('hunt_version', sa.Integer(), nullable=True),
    sa.Column('query', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('query_fingerprint', sa.String(length=64), nullable=False),
    sa.Column('executed_by', sa.String(length=64), nullable=False),
    sa.Column('executed_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('total', sa.Integer(), nullable=False),
    sa.Column('truncated', sa.Boolean(), nullable=False),
    sa.Column('duration_ms', sa.Integer(), nullable=False),
    sa.Column('rows_scanned', sa.Integer(), nullable=False),
    sa.Column('groups', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('event_ids', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('related_alert_ids', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('hunt_executions', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_hunt_executions_executed_at'), ['executed_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_hunt_executions_hunt_id'), ['hunt_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_hunt_executions_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('hunt_versions',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('hunt_id', sa.String(length=64), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('query', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('window_relative', sa.String(length=16), nullable=True),
    sa.Column('params', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('techniques', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('updated_by', sa.String(length=64), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('hunt_id', 'version')
    )
    with op.batch_alter_table('hunt_versions', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_hunt_versions_hunt_id'), ['hunt_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_hunt_versions_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('hunts',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('shared', sa.Boolean(), nullable=False),
    sa.Column('created_by', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('current_version', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('hunts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_hunts_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('report_schedules',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('type', sa.String(length=24), nullable=False),
    sa.Column('title', sa.String(length=300), nullable=False),
    sa.Column('frequency', sa.String(length=16), nullable=False),
    sa.Column('window', sa.String(length=8), nullable=False),
    sa.Column('timezone', sa.String(length=64), nullable=False),
    sa.Column('recipients', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('next_run_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_run_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_report_id', sa.String(length=64), nullable=True),
    sa.Column('created_by', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('report_schedules', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_report_schedules_enabled'), ['enabled'], unique=False)
        batch_op.create_index(batch_op.f('ix_report_schedules_next_run_at'), ['next_run_at'], unique=False)
        batch_op.create_index(batch_op.f('ix_report_schedules_tenant_id'), ['tenant_id'], unique=False)

    op.create_table('reports',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('type', sa.String(length=24), nullable=False),
    sa.Column('title', sa.String(length=300), nullable=False),
    sa.Column('params', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('created_by', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('schedule_id', sa.String(length=64), nullable=True),
    sa.Column('content_hash', sa.String(length=64), nullable=True),
    sa.Column('metrics', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=True),
    sa.Column('sections', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=False),
    sa.Column('ai_summary', sa.Text(), nullable=True),
    sa.Column('ai_summary_verifier', sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql'), nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('reports', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_reports_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_reports_tenant_id'), ['tenant_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_reports_type'), ['type'], unique=False)

    op.create_table('vulnerabilities',
    sa.Column('id', sa.String(length=64), nullable=False),
    sa.Column('tenant_id', sa.String(length=64), nullable=False),
    sa.Column('cve_id', sa.String(length=32), nullable=False),
    sa.Column('asset_id', sa.String(length=64), nullable=False),
    sa.Column('cvss', sa.Float(), nullable=True),
    sa.Column('exploited_status', sa.String(length=24), nullable=False),
    sa.Column('patch_state', sa.String(length=24), nullable=False),
    sa.Column('observed_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('summary', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('tenant_id', 'asset_id', 'cve_id')
    )
    with op.batch_alter_table('vulnerabilities', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_vulnerabilities_asset_id'), ['asset_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_vulnerabilities_cve_id'), ['cve_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_vulnerabilities_tenant_id'), ['tenant_id'], unique=False)

    with op.batch_alter_table('assets', schema=None) as batch_op:
        batch_op.alter_column('criticality',
               existing_type=sa.INTEGER(),
               nullable=True)

    if op.get_bind().dialect.name != "postgresql":
        return
    # RLS on the tenant-owned Phase 2 tables (same policy as 0002/0003) + runtime grants for the non-owner role
    for t in ("hunts", "hunt_versions", "hunt_executions", "vulnerabilities", "reports", "report_schedules"):
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = current_setting('app.tenant_id', true)) "
            f"WITH CHECK (tenant_id = current_setting('app.tenant_id', true))"
        )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO triagepilot_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO triagepilot_app")
    for t in ("audit_events", "case_events"):  # the blanket grant must not restore mutation rights on append-only tables
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {t} FROM triagepilot_app")
    op.execute("REVOKE ALL ON alembic_version FROM triagepilot_app")


def downgrade() -> None:
    
    with op.batch_alter_table('assets', schema=None) as batch_op:
        batch_op.alter_column('criticality',
               existing_type=sa.INTEGER(),
               nullable=False)

    with op.batch_alter_table('vulnerabilities', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_vulnerabilities_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_vulnerabilities_cve_id'))
        batch_op.drop_index(batch_op.f('ix_vulnerabilities_asset_id'))

    op.drop_table('vulnerabilities')
    with op.batch_alter_table('reports', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_reports_type'))
        batch_op.drop_index(batch_op.f('ix_reports_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_reports_status'))

    op.drop_table('reports')
    with op.batch_alter_table('report_schedules', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_report_schedules_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_report_schedules_next_run_at'))
        batch_op.drop_index(batch_op.f('ix_report_schedules_enabled'))

    op.drop_table('report_schedules')
    with op.batch_alter_table('hunts', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_hunts_tenant_id'))

    op.drop_table('hunts')
    with op.batch_alter_table('hunt_versions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_hunt_versions_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_hunt_versions_hunt_id'))

    op.drop_table('hunt_versions')
    with op.batch_alter_table('hunt_executions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_hunt_executions_tenant_id'))
        batch_op.drop_index(batch_op.f('ix_hunt_executions_hunt_id'))
        batch_op.drop_index(batch_op.f('ix_hunt_executions_executed_at'))

    op.drop_table('hunt_executions')
    
