"""threat detectors: detector_configs, detector_state, detector_findings, repo_scans, notification_rules, agents (all tenant-scoped, RLS)

Additive: six new tables, nothing is altered, nothing is backfilled (no detector has run yet).

Revision ID: 0046
Revises: 0045
"""
import sqlalchemy as sa
from alembic import op

revision = '0046'
down_revision = '0045'
branch_labels = None
depends_on = None

_TABLES = ("detector_configs", "detector_state", "detector_findings", "repo_scans", "notification_rules", "agents")
_DT = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        'detector_configs',
        sa.Column('tenant_id', sa.String(length=64), nullable=False), sa.Column('detector_id', sa.String(length=64), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False), sa.Column('config', sa.JSON(), nullable=False),
        sa.Column('updated_by', sa.String(length=64), nullable=False), sa.Column('updated_at', _DT, nullable=False),
        sa.PrimaryKeyConstraint('tenant_id', 'detector_id'),
    )
    op.create_table(
        'detector_state',
        sa.Column('tenant_id', sa.String(length=64), nullable=False), sa.Column('detector_id', sa.String(length=64), nullable=False),
        sa.Column('key', sa.String(length=200), nullable=False), sa.Column('value', sa.JSON(), nullable=False),
        sa.Column('expires_at', _DT, nullable=True), sa.Column('updated_at', _DT, nullable=False),
        sa.PrimaryKeyConstraint('tenant_id', 'detector_id', 'key'),
    )
    op.create_index('ix_detector_state_expires_at', 'detector_state', ['expires_at'])
    op.create_table(
        'detector_findings',
        sa.Column('id', sa.String(length=64), nullable=False), sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('detector_id', sa.String(length=64), nullable=False), sa.Column('detector_version', sa.String(length=32), nullable=False),
        sa.Column('category', sa.String(length=16), nullable=False), sa.Column('severity', sa.String(length=16), nullable=False),
        sa.Column('title', sa.String(length=400), nullable=False), sa.Column('explanation', sa.Text(), nullable=False),
        sa.Column('entity', sa.JSON(), nullable=False), sa.Column('evidence_event_ids', sa.JSON(), nullable=False),
        sa.Column('threshold', sa.JSON(), nullable=False), sa.Column('attack_ids', sa.JSON(), nullable=False),
        sa.Column('fingerprint', sa.String(length=80), nullable=False), sa.Column('alert_id', sa.String(length=64), nullable=True),
        sa.Column('proposed_action_id', sa.String(length=64), nullable=True), sa.Column('created_at', _DT, nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_detector_findings_tenant_id', 'detector_findings', ['tenant_id'])
    op.create_index('ix_findings_tenant_time', 'detector_findings', ['tenant_id', 'created_at'])
    op.create_index('ix_findings_detector', 'detector_findings', ['tenant_id', 'detector_id', 'created_at'])
    op.create_index('ix_findings_category', 'detector_findings', ['tenant_id', 'category', 'created_at'])
    op.create_table(
        'repo_scans',
        sa.Column('id', sa.String(length=64), nullable=False), sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('source', sa.JSON(), nullable=False), sa.Column('status', sa.String(length=16), nullable=False), sa.Column('error', sa.Text(), nullable=True),
        sa.Column('files_scanned', sa.Integer(), nullable=False), sa.Column('summary', sa.JSON(), nullable=False),
        sa.Column('malicious_packages_db_version', sa.String(length=64), nullable=True), sa.Column('findings', sa.JSON(), nullable=False),
        sa.Column('archive_ref', sa.String(length=400), nullable=True), sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', _DT, nullable=False), sa.Column('completed_at', _DT, nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_repo_scans_tenant_id', 'repo_scans', ['tenant_id'])
    op.create_index('ix_repo_scans_status', 'repo_scans', ['status'])
    op.create_index('ix_scans_tenant_time', 'repo_scans', ['tenant_id', 'created_at'])
    op.create_table(
        'notification_rules',
        sa.Column('id', sa.String(length=64), nullable=False), sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False), sa.Column('match', sa.JSON(), nullable=False),
        sa.Column('channel_id', sa.String(length=64), nullable=False), sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('last_fired_at', _DT, nullable=True), sa.Column('created_by', sa.String(length=64), nullable=False), sa.Column('created_at', _DT, nullable=False),
        sa.PrimaryKeyConstraint('id'), sa.UniqueConstraint('tenant_id', 'name', name='uq_notification_rules_name'),
    )
    op.create_index('ix_notification_rules_tenant_id', 'notification_rules', ['tenant_id'])
    op.create_table(
        'agents',
        sa.Column('id', sa.String(length=64), nullable=False), sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False), sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('allowed_actions', sa.JSON(), nullable=False), sa.Column('allowed_egress', sa.JSON(), nullable=False),
        sa.Column('decoys', sa.Boolean(), nullable=False), sa.Column('disabled', sa.Boolean(), nullable=False), sa.Column('disabled_reason', sa.Text(), nullable=True),
        sa.Column('last_seen_at', _DT, nullable=True), sa.Column('created_by', sa.String(length=64), nullable=False), sa.Column('created_at', _DT, nullable=False),
        sa.PrimaryKeyConstraint('id'), sa.UniqueConstraint('tenant_id', 'name', name='uq_agents_name'),
    )
    op.create_index('ix_agents_tenant_id', 'agents', ['tenant_id'])
    if op.get_bind().dialect.name != "postgresql":
        return
    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
        op.execute(f"CREATE POLICY tenant_isolation ON {table} USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO triagepilot_app")


def downgrade() -> None:
    for table in reversed(_TABLES):
        op.drop_table(table)
