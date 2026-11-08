"""normalized_events: a GIN index on the lowercased entity values, so an indicator lookup finds its sightings without scanning the tenant's events

GET /v1/intel/lookup counted the tenant's sightings with ``search_text LIKE '%value%'``. The trigram index (migration 0002) cannot serve a value with fewer than three usable characters
or one made of punctuation and single digits (``0``, ``1.2.3.4``), so the database read every event of the tenant (about 650,000 on the scan tenant: 5.6-11.8 s per call).

``tp_entity_values(entities)`` is the array of the lowercased ``value`` of every entity of an event (IMMUTABLE, so it can be indexed). The lookup asks
``tp_entity_values(entities) @> ARRAY['1.2.3.4']``, an exact, case-insensitive match served by ``ix_events_entity_values``.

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


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute(f"""
        CREATE OR REPLACE FUNCTION {_FN}(entities jsonb) RETURNS text[] AS $$
            SELECT COALESCE(array_agg(lower(x->>'value')), ARRAY[]::text[]) FROM jsonb_array_elements(
                CASE WHEN jsonb_typeof(entities) = 'array' THEN entities ELSE '[]'::jsonb END) x
        $$ LANGUAGE sql IMMUTABLE PARALLEL SAFE""")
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
    op.execute(f"DROP FUNCTION IF EXISTS {_FN}(jsonb)")
