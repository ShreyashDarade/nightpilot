#!/bin/sh
# Spec gate 6 (migrations): upgrade head -> downgrade base -> upgrade head on a THROWAWAY Postgres 16 (+pgvector, the
# app role created exactly as in production). Passes only if every step succeeds AND:
#   * after `downgrade base` no application table, policy or type is left behind,
#   * the schema after the second `upgrade head` is byte-identical (pg_dump --schema-only) to the first,
#   * the database ends at the single Alembic head this build ships.
#
#   sh scripts/migrations_roundtrip.sh          (from the repo root; images: tp-prod-postgres/tp-prod-api, built by compose)
# Uses its own network and containers (tp-mig-*), removed on exit. Credentials are random per run and never printed.
set -eu
D=${DOCKER:-docker}
PG_IMAGE=${TP_PG_IMAGE:-tp-prod-postgres:local}
API_IMAGE=${TP_API_IMAGE:-tp-prod-api:local}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
INITDB="$ROOT/deploy/prod/postgres/01-app-role.sh"
command -v cygpath >/dev/null 2>&1 && INITDB=$(cygpath -m "$INITDB")
export MSYS_NO_PATHCONV=1
id=$$
NET=tp-mig-net-$id; PG=tp-mig-pg-$id
OWNER_PW=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n'); APP_PW=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
cleanup() { $D rm -f "$PG" >/dev/null 2>&1 || true; $D network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
PYB=$(command -v python3 || command -v python)
now() { "$PYB" -c 'import time; print(f"{time.time():.3f}")' 2>/dev/null || date +%s; }

$D network create --internal "$NET" >/dev/null
$D run -d --name "$PG" --network "$NET" -e POSTGRES_USER=triagepilot -e POSTGRES_DB=triagepilot -e POSTGRES_PASSWORD="$OWNER_PW" \
  -e TP_APP_DB_PASSWORD="$APP_PW" -v "$INITDB:/docker-entrypoint-initdb.d/01-app-role.sh:ro" "$PG_IMAGE" >/dev/null
for _ in $(seq 1 60); do $D exec "$PG" pg_isready -q -U triagepilot -d triagepilot 2>/dev/null && $D exec "$PG" psql -qAt -U triagepilot -d triagepilot -c "select 1 from pg_roles where rolname='triagepilot_app'" 2>/dev/null | grep -q 1 && break; sleep 1; done
sql() { $D exec "$PG" psql -X -qAt -U triagepilot -d triagepilot -c "$1"; }
alembic() { $D run --rm --network "$NET" -e TP_ENV=test -e TP_MIGRATION_DATABASE_URL="postgresql://triagepilot:$OWNER_PW@$PG:5432/triagepilot" \
  --entrypoint alembic "$API_IMAGE" "$@"; }
schema() { $D exec "$PG" pg_dump -U triagepilot -d triagepilot --schema-only --no-owner --exclude-table=alembic_version | grep -v -e '^--' -e '^.restrict ' -e '^.unrestrict ' | sed '/^$/d'; }  # pg_dump >= 16.10 adds a random \restrict token per dump
counts() { sql "select (select count(*) from pg_tables where schemaname='public' and tablename<>'alembic_version')||' tables, '||(select count(*) from pg_policies where schemaname='public')||' RLS policies, '||(select count(*) from pg_indexes where schemaname='public' and tablename<>'alembic_version')||' indexes'"; }

fail=0
step() { printf '%-44s' "$1"; }
head=$(alembic heads 2>/dev/null | awk '{print $1}' | tr -d '\r')
echo "migration round-trip on Postgres $(sql 'show server_version' | tr -d '\r'), expected head: $head"

t0=$(now); step "1. upgrade head"
if alembic upgrade head >/tmp/tp-mig-$id.log 2>&1; then echo "ok  ($(counts))"; else echo "FAILED"; tail -20 /tmp/tp-mig-$id.log; exit 1; fi
schema > "/tmp/tp-mig-$id.schema1"
t1=$(now); step "2. downgrade base"
if alembic downgrade base >/tmp/tp-mig-$id.log 2>&1; then echo "ok  ($(counts))"; else echo "FAILED"; tail -20 /tmp/tp-mig-$id.log; exit 1; fi
left=$(sql "select count(*) from pg_tables where schemaname='public' and tablename<>'alembic_version'")
types=$(sql "select count(*) from pg_type t join pg_namespace n on n.oid=t.typnamespace where n.nspname='public' and t.typtype='e'")
pol=$(sql "select count(*) from pg_policies where schemaname='public'")
step "   nothing left behind"
if [ "$left" = 0 ] && [ "$types" = 0 ] && [ "$pol" = 0 ]; then echo "ok"; else echo "FAILED ($left tables, $types enum types, $pol policies remain)"; fail=1; fi
t2=$(now); step "3. upgrade head again"
if alembic upgrade head >/tmp/tp-mig-$id.log 2>&1; then echo "ok  ($(counts))"; else echo "FAILED"; tail -20 /tmp/tp-mig-$id.log; exit 1; fi
t3=$(now)
schema > "/tmp/tp-mig-$id.schema2"
step "   schema identical to the first upgrade"
if diff -q "/tmp/tp-mig-$id.schema1" "/tmp/tp-mig-$id.schema2" >/dev/null; then echo "ok  ($(wc -l < /tmp/tp-mig-$id.schema1 | tr -d ' ') DDL lines)"; else echo "FAILED"; diff "/tmp/tp-mig-$id.schema1" "/tmp/tp-mig-$id.schema2" | head -20; fail=1; fi
cur=$(alembic current 2>/dev/null | awk '{print $1}' | tr -d '\r')
step "   at head"
if [ -n "$head" ] && [ "$cur" = "$head" ]; then echo "ok  ($cur)"; else echo "FAILED (current '$cur', head '$head')"; fail=1; fi
step "   app role is not owner, RLS forced"
forced=$(sql "select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relforcerowsecurity")
owner=$(sql "select count(*) from pg_tables where schemaname='public' and tableowner='triagepilot_app'")
if [ "$owner" = 0 ] && [ "$forced" -gt 0 ]; then echo "ok  ($forced tables FORCE RLS)"; else echo "FAILED (owned by app: $owner, forced: $forced)"; fail=1; fi
step "   app role can read alembic_version"   # /readyz compares it with the head; granted by migration 0021 (replaces a deployment-side step)
priv=$(sql "select has_table_privilege('triagepilot_app','alembic_version','SELECT')" | tr -d '\r')
if [ "$priv" = t ]; then echo "ok"; else echo "FAILED (has_table_privilege = '$priv')"; fail=1; fi
step "   alembic check (models vs migrations)"
if alembic check >/tmp/tp-mig-$id.log 2>&1; then echo "ok"; else echo "DRIFT (informational): $(grep -m1 -iE 'detected|error' /tmp/tp-mig-$id.log | cut -c1-110)"; fi
rm -f /tmp/tp-mig-$id.*
"$PYB" -c "print(f'timings: upgrade {$t1-$t0:.1f}s, downgrade {$t2-$t1:.1f}s, re-upgrade {$t3-$t2:.1f}s')" 2>/dev/null || true
[ $fail = 0 ] && echo "RESULT: PASS (upgrade -> downgrade base -> upgrade round-trip is clean)" || echo "RESULT: FAIL"
exit $fail
