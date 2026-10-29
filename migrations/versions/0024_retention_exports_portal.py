"""retention_policy, retention_runs, data_exports (RLS) + tenant_policy.portal_comments

Revision ID: 0024
Revises: 0023
"""
import sqlalchemy as sa
from alembic import op

revision = '0024'
down_revision = '0023'
branch_labels = None
depends_on = None

_TABLES = ("retention_policy", "retention_runs", "data_exports")


def upgrade() -> None:
    op.add_column('tenant_policy', sa.Column('portal_comments', sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table(
        'retention_policy',
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('days', sa.JSON(), nullable=False),
        sa.Column('updated_by', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('tenant_id'),
    )
    op.create_table(
        'retention_runs',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('trigger', sa.String(length=12), nullable=False),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('results', sa.JSON(), nullable=False),
        sa.Column('error_category', sa.String(length=48), nullable=True),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('retry_of', sa.String(length=64), nullable=True),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_retention_runs_tenant_id', 'retention_runs', ['tenant_id'])
    op.create_index('ix_retention_runs_tenant', 'retention_runs', ['tenant_id', 'created_at'])
    op.create_table(
        'data_exports',
        sa.Column('id', sa.String(length=64), nullable=False),
        sa.Column('tenant_id', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('progress', sa.Integer(), nullable=False),
        sa.Column('files', sa.JSON(), nullable=False),
        sa.Column('manifest_sha256', sa.String(length=64), nullable=True),
        sa.Column('error', sa.String(length=200), nullable=True),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_data_exports_tenant_id', 'data_exports', ['tenant_id'])
    op.create_index('ix_data_exports_tenant', 'data_exports', ['tenant_id', 'created_at'])
    if op.get_bind().dialect.name != "postgresql":
        return
    for t in _TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = current_setting('app.tenant_id', true)) "
                   f"WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO triagepilot_app")
    # Retention must be able to remove a closed case, but its timeline (case_events) stays append-only for every other code path. The only way
    # through is this SECURITY DEFINER function: it checks the tenant from the session binding, that the case is closed and past the cutoff,
    # and the append-only trigger lets a DELETE pass only while current_user (the owner, inside the function) differs from session_user (the app role).
    op.execute("""
        CREATE OR REPLACE FUNCTION tp_forbid_mutation() RETURNS trigger AS $$
        BEGIN
          IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'case_events' AND current_user <> session_user THEN RETURN OLD; END IF;
          RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
        END;
        $$ LANGUAGE plpgsql;""")
    op.execute("""
        CREATE OR REPLACE FUNCTION tp_purge_closed_case(p_case_id text, p_cutoff timestamptz) RETURNS integer
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
        DECLARE tid text := current_setting('app.tenant_id', true);
        BEGIN
          IF tid IS NULL OR tid = '' THEN RAISE EXCEPTION 'no tenant bound' USING ERRCODE = 'insufficient_privilege'; END IF;
          IF NOT EXISTS (SELECT 1 FROM cases WHERE id = p_case_id AND tenant_id = tid AND status = 'closed' AND updated_at < p_cutoff) THEN RETURN 0; END IF;
          DELETE FROM case_events WHERE case_id = p_case_id AND tenant_id = tid;
          DELETE FROM case_alerts WHERE case_id = p_case_id AND tenant_id = tid;
          DELETE FROM cases WHERE id = p_case_id AND tenant_id = tid;
          RETURN 1;
        END; $$;""")
    op.execute("REVOKE ALL ON FUNCTION tp_purge_closed_case(text, timestamptz) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION tp_purge_closed_case(text, timestamptz) TO triagepilot_app")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP FUNCTION IF EXISTS tp_purge_closed_case(text, timestamptz)")
        op.execute("""
            CREATE OR REPLACE FUNCTION tp_forbid_mutation() RETURNS trigger AS $$
            BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege'; END;
            $$ LANGUAGE plpgsql;""")
    op.drop_table('data_exports')
    op.drop_table('retention_runs')
    op.drop_table('retention_policy')
    op.drop_column('tenant_policy', 'portal_comments')
