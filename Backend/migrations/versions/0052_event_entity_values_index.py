"""normalized_events: a GIN index on the lowercased entity values, so an indicator lookup finds its sightings without scanning the tenant's events

GET /v1/intel/lookup counted the tenant's sightings with ``search_text LIKE '%value%'``. The trigram index (migration 0002) cannot serve a value with fewer than three usable characters
or one made of punctuation and single digits (``0``, ``1.2.3.4``), so the database read every event of the tenant (about 650,000 on the scan tenant: 5.6-11.8 s per call).

``tp_entity_values(entities)`` is the array of the lowercased ``value`` of every entity of an event (IMMUTABLE, so it can be indexed). The lookup asks
``tp_entity_values(entities) @> ARRAY['1.2.3.4']``, an exact, case-insensitive match served by ``ix_events_entity_values``.

The lookup does not query the table directly: it calls ``tp_event_sightings(tenant, value, limit)``, a SECURITY DEFINER function that re-checks the tenant against ``app.tenant_id`` itself (the
API role's row level security would otherwise keep PostgreSQL from using the index for a non-leakproof ``@>``). EXECUTE is revoked from PUBLIC and granted to ``triagepilot_app`` only.

Additive. On PostgreSQL the index is built CONCURRENTLY (outside the migration's transaction), so ingest keeps writing while it is built; a leftover INVALID index from an interrupted
build is dropped first. SQLite has no equivalent (its lookups keep the substring prefilter), nothing is created there.

Revision ID: 0052
Revises: 0051
"""
from alembic import op

revision = '0052'
down_revision = '0051'
branch_labels = None
depends_on = None

_INDEX = "ix_events_entity_values"
_FN = "tp_entity_values"
_SIGHTINGS_FN = "tp_event_sightings"


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(f"""
        CREATE OR REPLACE FUNCTION {_FN}(entities jsonb) RETURNS text[] AS $$
            SELECT COALESCE(array_agg(lower(x->>'value')), ARRAY[]::text[]) FROM jsonb_array_elements(
                CASE WHEN jsonb_typeof(entities) = 'array' THEN entities ELSE '[]'::jsonb END) x
        $$ LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog""")  # pinned: the index expression runs under whoever writes or maintains the table (security review, hardening 4)
    # The lookup reads through THIS function, not through a bare query: the API role (triagepilot_app, NOBYPASSRLS) runs under row level security, and PostgreSQL does not let a WHERE clause
    # whose operator is not LEAKPROOF (LIKE, array @>) use an index below the policy qual, so the same statement is a scan of the tenant's events for the API role even though it is an index
    # lookup for a superuser. The function runs as its owner (the migration role, which bypasses RLS) and therefore does its own tenant check: it answers only for the tenant the session
    # has bound (app.tenant_id), and for no tenant at all when none is bound. Keep it this small; it is the one place the policy is re-implemented.
    op.execute(f"""
        CREATE OR REPLACE FUNCTION {_SIGHTINGS_FN}(p_tenant text, p_value text, p_limit integer)
        RETURNS TABLE (event_time timestamptz, alert_id text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT n.event_time, n.alert_id::text FROM public.normalized_events n
            WHERE p_tenant <> ''
              AND p_tenant = current_setting('app.tenant_id', true)
              AND n.tenant_id = p_tenant
              AND public.{_FN}(n.entities) @> ARRAY[p_value]
            ORDER BY n.event_time DESC
            LIMIT GREATEST(0, LEAST(COALESCE(p_limit, 0), 10001))
        $$""")  # search_path is pg_catalog ONLY and every relation/function is schema-qualified: nothing in public (or a temp schema) can take the place of an operator the owner runs
    op.execute(f"REVOKE ALL ON FUNCTION {_SIGHTINGS_FN}(text, text, integer) FROM PUBLIC")
    op.execute(f"""
        DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'triagepilot_app') THEN
            GRANT EXECUTE ON FUNCTION {_SIGHTINGS_FN}(text, text, integer) TO triagepilot_app;
          ELSE
            RAISE NOTICE 'role triagepilot_app does not exist: EXECUTE on {_SIGHTINGS_FN} was NOT granted to it; run the application-role setup (deploy/prod/postgres/01-app-role.sh) and grant it, or every indicator lookup fails with permission denied';
          END IF;
        END $$""")
    with op.get_context().autocommit_block():
        op.execute(f"""
            DO $$ BEGIN
              IF EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = '{_INDEX}' AND NOT i.indisvalid) THEN
                DROP INDEX {_INDEX};
              END IF;
            END $$""")
        op.execute(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {_INDEX} ON normalized_events USING gin ({_FN}(entities))")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    with op.get_context().autocommit_block():
        op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {_INDEX}")
    op.execute(f"DROP FUNCTION IF EXISTS {_SIGHTINGS_FN}(text, text, integer)")
    op.execute(f"DROP FUNCTION IF EXISTS {_FN}(jsonb)")
