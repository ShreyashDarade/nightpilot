"""Phase 3: bring-your-own-key provider keys, per-tenant AI settings, AI usage metering

Revision ID: 0006
Revises: 0005
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), 'postgresql')
_TABLES = ("ai_provider_keys", "ai_settings", "ai_usage")


def upgrade() -> None:
    op.create_table(
        'ai_provider_keys',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('provider', sa.String(length=24), nullable=False),
        sa.Column('ciphertext', sa.Text(), nullable=False),
        sa.Column('key_last4', sa.String(length=8), nullable=False),
        sa.Column('set_by', sa.String(length=64), nullable=False),
        sa.Column('set_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('last_tested_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_test_latency_ms', sa.Integer(), nullable=True),
        sa.Column('last_error_category', sa.String(length=32), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tenant_id', 'provider'),
    )
    op.create_index('ix_ai_provider_keys_tenant_id', 'ai_provider_keys', ['tenant_id'])
    op.create_table(
        'ai_settings',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('settings', _JSON, nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('updated_by', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('tenant_id'),
    )
    op.create_table(
        'ai_usage',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('ts', sa.DateTime(timezone=True), nullable=False),
        sa.Column('purpose', sa.String(length=24), nullable=False),
        sa.Column('provider', sa.String(length=24), nullable=False),
        sa.Column('model', sa.String(length=100), nullable=False),
        sa.Column('input_tokens', sa.Integer(), nullable=False),
        sa.Column('output_tokens', sa.Integer(), nullable=False),
        sa.Column('cost_usd', sa.Float(), nullable=True),  # NULL = unknown price, never coerced to 0
        sa.Column('latency_ms', sa.Integer(), nullable=False),
        sa.Column('degraded', sa.Boolean(), nullable=False),
        sa.Column('reason', sa.String(length=64), nullable=True),
        sa.Column('settings_version', sa.Integer(), nullable=True),
        sa.Column('ref', sa.String(length=64), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_ai_usage_tenant_id', 'ai_usage', ['tenant_id'])
    op.create_index('ix_ai_usage_tenant_ts', 'ai_usage', ['tenant_id', 'ts'])
    with op.batch_alter_table('investigation_runs', schema=None) as batch_op:
        batch_op.add_column(sa.Column('ai_selection', _JSON, nullable=True))

    if op.get_bind().dialect.name != "postgresql":
        return
    for t in _TABLES:  # same RLS policy as every tenant-owned table
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = current_setting('app.tenant_id', true)) "
            f"WITH CHECK (tenant_id = current_setting('app.tenant_id', true))"
        )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO triagepilot_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO triagepilot_app")
    for t in ("audit_events", "case_events"):
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {t} FROM triagepilot_app")
    op.execute("REVOKE ALL ON alembic_version FROM triagepilot_app")


def downgrade() -> None:
    with op.batch_alter_table('investigation_runs', schema=None) as batch_op:
        batch_op.drop_column('ai_selection')
    for t in reversed(_TABLES):
        op.drop_table(t)
