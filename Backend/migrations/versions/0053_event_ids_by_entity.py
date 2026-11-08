"""tp_event_ids(): the newest events of a tenant in a window that hold ALL of the given entity values, through the entity index (hunts with an entity filter)

POST /v1/hunts/run with a user/host/ip/entity filter turned the value into ``search_text LIKE '%value%'`` inside the candidate query. For the API role (row level security) PostgreSQL does not use
an index for a non-leakproof LIKE, so a filter that matches few events walked the whole window: 22-60 s on a 560k-event tenant, and a 503 after the 30 s statement timeout.

This function is built exactly on tp_event_sightings (migration 0052, independently reviewed): SECURITY DEFINER, ``search_path = pg_catalog`` only with every relation and function schema-qualified, the
tenant re-checked against ``app.tenant_id`` (an empty tenant is refused), EXECUTE revoked from PUBLIC and granted to ``triagepilot_app`` only. It returns ONLY event ids, newest first (the hunt's own order,
ties by id), and it is strict about its arguments, because a SECURITY DEFINER function must not turn a sloppy call into a scan: no values / more than 8 / a multi-dimensional array / a NULL or empty value / a NULL or reversed or
longer-than-31-days window -> no rows (never "everything"); the limit is clamped to 0..20,000 (NULL or negative -> 0 rows). Values are lower-cased inside, as the index expression is.

The caller (hunting.py) keeps every exact check (entity kind and value, technique prefix) on the returned candidates, so the ids only have to be a superset of the true matches.

Additive: one function, no table, no data. Needs ix_events_entity_values from migration 0052. Nothing is created on SQLite.

Revision ID: 0053
Revises: 0052
"""
from alembic import op

revision = '0053'
down_revision = '0052'
branch_labels = None
depends_on = None

_FN = "tp_event_ids"
_SIG = "text, text[], timestamptz, timestamptz, integer"


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(f"""
        CREATE OR REPLACE FUNCTION {_FN}(p_tenant text, p_values text[], p_from timestamptz, p_to timestamptz, p_limit integer)
        RETURNS TABLE (id text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT n.id::text FROM public.normalized_events n
            WHERE p_tenant <> ''
              AND p_tenant = current_setting('app.tenant_id', true)
              AND n.tenant_id = p_tenant
              AND array_ndims(p_values) = 1
              AND cardinality(p_values) BETWEEN 1 AND 8
              AND array_position(p_values, NULL::text) IS NULL
              AND array_position(p_values, ''::text) IS NULL
              AND p_to - p_from BETWEEN interval '0' AND interval '31 days'
              AND n.event_time >= p_from AND n.event_time <= p_to
              AND public.tp_entity_values(n.entities) @> ARRAY(SELECT lower(v) FROM unnest(p_values) v)
            ORDER BY n.event_time DESC, n.id
            LIMIT GREATEST(0, LEAST(COALESCE(p_limit, 0), 20000))
        $$""")  # nothing in public (or a temp schema) can stand in for an operator the owner runs; a NULL bound or array makes a comparison NULL: no rows
    op.execute(f"REVOKE ALL ON FUNCTION {_FN}({_SIG}) FROM PUBLIC")
    op.execute(f"""
        DO $$ BEGIN
          IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'triagepilot_app') THEN
            GRANT EXECUTE ON FUNCTION {_FN}({_SIG}) TO triagepilot_app;
          ELSE
            RAISE NOTICE 'role triagepilot_app does not exist: EXECUTE on {_FN} was NOT granted to it; run the application-role setup (deploy/prod/postgres/01-app-role.sh) and grant it, or hunts with an entity filter fail with permission denied';
          END IF;
        END $$""")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(f"DROP FUNCTION IF EXISTS {_FN}({_SIG})")
