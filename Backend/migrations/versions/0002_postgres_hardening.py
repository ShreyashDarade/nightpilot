"""Postgres hardening: row level security on tenant_id, append-only triggers, pgvector, FTS indexes.

Defense in depth (spec 9.2): the API always filters by tenant server-side; RLS additionally
makes a missing filter fail closed. The runtime role (``triagepilot_app``) is NOT the table owner
and NOT a superuser, so policies apply to it; tables are also FORCEd for the owner.
No-op on SQLite.

Revision ID: 0002
Revises: 0001
"""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TENANT_TABLES = [
    "connectors", "idempotency_keys", "raw_events", "dead_letters", "alerts", "normalized_events", "alert_links",
    "evidence", "run_evidence", "investigation_runs", "run_feedback", "cases", "case_alerts", "case_events",
    "action_requests", "assets", "audit_events", "audit_heads",
]
APPEND_ONLY = ["audit_events", "case_events"]


def _is_pg() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def upgrade() -> None:
    if not _is_pg():
        return
    # app role (created by deploy/prod/postgres/01-app-role.sh; created here too if missing, without a password)
    op.execute("""
        DO $$ BEGIN
          IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'triagepilot_app') THEN
            CREATE ROLE triagepilot_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
          END IF;
        END $$;""")
    # pgvector (embeddings / hybrid retrieval) and pg_trgm (search). Present in the compose image; optional
    # elsewhere, so a minimal Postgres without contrib still migrates (search falls back to LIKE seq scans).
    for ext in ("vector", "pg_trgm"):
        op.execute(f"DO $$ BEGIN CREATE EXTENSION IF NOT EXISTS {ext}; EXCEPTION WHEN OTHERS THEN "
                   f"RAISE NOTICE 'extension {ext} unavailable: %', SQLERRM; END $$")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = current_setting('app.tenant_id', true)) "
            f"WITH CHECK (tenant_id = current_setting('app.tenant_id', true))"
        )
    # knowledge docs: own tenant rows plus the shared 'global' corpus (read-only for everyone)
    op.execute("ALTER TABLE knowledge_docs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE knowledge_docs FORCE ROW LEVEL SECURITY")
    op.execute("DROP POLICY IF EXISTS tenant_read ON knowledge_docs")
    op.execute("CREATE POLICY tenant_read ON knowledge_docs FOR SELECT USING "
               "(tenant_id = current_setting('app.tenant_id', true) OR tenant_id = 'global')")
    op.execute("DROP POLICY IF EXISTS tenant_write ON knowledge_docs")
    op.execute("CREATE POLICY tenant_write ON knowledge_docs FOR ALL USING (tenant_id = current_setting('app.tenant_id', true)) "
               "WITH CHECK (tenant_id = current_setting('app.tenant_id', true))")
    # append-only: application roles cannot update or delete audit / case timeline rows (FR-013, FR-011)
    op.execute("""
        CREATE OR REPLACE FUNCTION tp_forbid_mutation() RETURNS trigger AS $$
        BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege'; END;
        $$ LANGUAGE plpgsql;""")
    for t in APPEND_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS {t}_append_only ON {t}")
        op.execute(f"CREATE TRIGGER {t}_append_only BEFORE UPDATE OR DELETE ON {t} FOR EACH ROW EXECUTE FUNCTION tp_forbid_mutation()")
        op.execute(f"CREATE TRIGGER {t}_no_truncate BEFORE TRUNCATE ON {t} FOR EACH STATEMENT EXECUTE FUNCTION tp_forbid_mutation()")
    # full-text search indexes backing the SearchIndex seam (alerts q=, event search)
    op.execute("""
        DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_extension WHERE extname = 'pg_trgm') THEN
            CREATE INDEX IF NOT EXISTS ix_alerts_search_trgm ON alerts USING gin (search_text gin_trgm_ops);
            CREATE INDEX IF NOT EXISTS ix_events_search_trgm ON normalized_events USING gin (search_text gin_trgm_ops);
          END IF;
        END $$;""")
    # runtime grants: DML only; users/tenants/memberships are global tables the app reads (and seeds in dev)
    op.execute("GRANT USAGE ON SCHEMA public TO triagepilot_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO triagepilot_app")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO triagepilot_app")
    for t in APPEND_ONLY:
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {t} FROM triagepilot_app")
    op.execute("REVOKE ALL ON alembic_version FROM triagepilot_app")


def downgrade() -> None:
    if not _is_pg():
        return
    for t in APPEND_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS {t}_append_only ON {t}")
        op.execute(f"DROP TRIGGER IF EXISTS {t}_no_truncate ON {t}")
    op.execute("DROP FUNCTION IF EXISTS tp_forbid_mutation()")
    for t in [*TENANT_TABLES, "knowledge_docs"]:
        op.execute(f"ALTER TABLE {t} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} DISABLE ROW LEVEL SECURITY")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {t}")
    op.execute("DROP POLICY IF EXISTS tenant_read ON knowledge_docs")
    op.execute("DROP POLICY IF EXISTS tenant_write ON knowledge_docs")
