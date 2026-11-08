#!/bin/sh
# Restore drill (spec gate 6): back up the running prod stack, restore that backup into a FRESH Postgres, and prove it.
#
#   1. sh scripts/backup_now.sh                      -> a new encrypted backup in S3 (MinIO), manifest from the source snapshot
#   2. a throwaway Postgres 16 container (same image, app role created by the same init script)
#   3. fetch -> sha256 check -> age decrypt (identity from deploy/prod/secrets) -> pg_restore --exit-on-error
#   4. per-table row count + content hash of the restored DB == the manifest taken inside the source's dump snapshot
#   5. migrations check: the restored DB is at the Alembic head of this build (`alembic current` == `alembic heads`)
#   6. RTO = seconds from "start fetching" to "restored, verified and migration-checked"
#
#   sh scripts/restore_drill.sh [--object tp-backups/postgres/tp-<ts>.dump.age] [--keep]
# Env: DOCKER (default docker), TP_COMPOSE_PROJECT (default tp-prod).
#      TP_IMAGE_TAG (default local) = the tag of the postgres and api images; TP_BACKUP_IMAGE_TAG = the tag of the backup image if it differs (default: TP_IMAGE_TAG).
set -eu
D=${DOCKER:-docker}
P=${TP_COMPOSE_PROJECT:-tp-prod}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SECRETS="$ROOT/deploy/prod/secrets"
INITDB="$ROOT/deploy/prod/postgres/01-app-role.sh"
VERIFY="$ROOT/deploy/prod/backup/restore_verify.sh"
if command -v cygpath >/dev/null 2>&1; then SECRETS=$(cygpath -m "$SECRETS"); INITDB=$(cygpath -m "$INITDB"); VERIFY=$(cygpath -m "$VERIFY"); fi
export MSYS_NO_PATHCONV=1
obj=""; keep=0
while [ $# -gt 0 ]; do case "$1" in --object) obj=$2; shift 2 ;; --keep) keep=1; shift ;; *) echo "unknown arg $1" >&2; exit 2 ;; esac; done
PYB=$(command -v python3 || command -v python)   # the CI runner has python3 only when setup-python is not used; WSL has python3 only
now() { "$PYB" -c 'import time; print(f"{time.time():.3f}")'; }

NET="${P}_backend"
DRILL_PG="tp-drill-pg-$$"
TMP=$(mktemp -d)
chmod 0755 "$TMP"   # mktemp makes it 0700: the Postgres container runs as the non-root user postgres and must be able to read the password files mounted from here
cleanup() { [ $keep = 1 ] || $D rm -fv "$DRILL_PG" >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

echo "== 1. backup the source (running $P stack)"
if [ -z "$obj" ]; then
  obj=$(DOCKER="$D" TP_COMPOSE_PROJECT="$P" sh "$ROOT/scripts/backup_now.sh" | tail -1 | tr -d '\r')
fi
echo "   object: $obj"

echo "== 2. fresh Postgres ($DRILL_PG on $NET)"
od -An -tx1 -N24 /dev/urandom | tr -d ' \n' > "$TMP/owner"; od -An -tx1 -N24 /dev/urandom | tr -d ' \n' > "$TMP/app"
TMPW=$TMP; command -v cygpath >/dev/null 2>&1 && TMPW=$(cygpath -m "$TMP")
$D run -d --name "$DRILL_PG" --network "$NET" --label tp.drill=1 \
  -e POSTGRES_USER=triagepilot -e POSTGRES_DB=triagepilot -e POSTGRES_PASSWORD_FILE=/run/drill/owner -e TP_APP_DB_PASSWORD_FILE=/run/drill/app \
  -v "$TMPW:/run/drill:ro" -v "$INITDB:/docker-entrypoint-initdb.d/01-app-role.sh:ro" tp-prod-postgres:${TP_IMAGE_TAG:-local} >/dev/null
for _ in $(seq 1 90); do
  $D exec "$DRILL_PG" psql -qAt -U triagepilot -d triagepilot -c "select 1 from pg_roles where rolname='triagepilot_app'" 2>/dev/null | grep -q 1 && break; sleep 1
done
echo "   ready: $($D exec "$DRILL_PG" psql -qAt -U triagepilot -d triagepilot -c 'show server_version' | tr -d '\r'), empty: $($D exec "$DRILL_PG" psql -qAt -U triagepilot -d triagepilot -c "select count(*) from pg_tables where schemaname='public'" | tr -d '\r') tables"

echo "== 3+4. fetch, verify, decrypt, restore, compare manifests"
t0=$(now)
set +e
$D run --rm --network "$NET" --user 0 \
  -e TP_DRILL_OBJECT="$obj" -e TP_DRILL_PGHOST="$DRILL_PG" -e TP_DRILL_PGPASSWORD_FILE=/run/drill/owner \
  -e TP_BACKUP_AGE_IDENTITY_FILE=/run/keys/backup_age_identity -e TP_S3_ACCESS_KEY=tp-backup -e TP_S3_SECRET_KEY_FILE=/run/keys/minio_backup_secret_key \
  -e TP_S3_ENDPOINT=http://minio:9000 \
  -v "$TMPW:/run/drill:ro" -v "$SECRETS/backup_age_identity:/run/keys/backup_age_identity:ro" \
  -v "$SECRETS/minio_backup_secret_key:/run/keys/minio_backup_secret_key:ro" -v "$VERIFY:/usr/local/bin/restore_verify.sh:ro" \
  --tmpfs /work:size=2g tp-prod-backup:${TP_BACKUP_IMAGE_TAG:-${TP_IMAGE_TAG:-local}} /bin/sh /usr/local/bin/restore_verify.sh | tee "$TMP/drill.out"
rc=$?
set -e
t_restored=$(now)

echo "== 5. migrations check on the restored database"
owner_pw=$(cat "$TMP/owner")
mig() { $D run --rm --network "$NET" -e TP_ENV=test -e TP_MIGRATION_DATABASE_URL="postgresql://triagepilot:$owner_pw@$DRILL_PG:5432/triagepilot" --entrypoint alembic tp-prod-api:${TP_IMAGE_TAG:-local} "$@" 2>/dev/null | awk '{print $1}' | tr -d '\r'; }
head=$(mig heads); cur=$(mig current)
t_end=$(now)
if [ -n "$head" ] && [ "$cur" = "$head" ]; then echo "DRILL migrations=at-head ($cur)"; mrc=0; else echo "DRILL migrations=MISMATCH (current '$cur', build head '$head')"; mrc=1; fi
rls=$($D exec "$DRILL_PG" psql -qAt -U triagepilot -d triagepilot -c "select count(*) from pg_policies where schemaname='public'" | tr -d '\r')
echo "DRILL rls_policies_restored=$rls"

echo "== 6. source now vs restored (informational: the source keeps changing after the snapshot)"
src_rows=$($D compose -p "$P" -f "$ROOT/deploy/prod/docker-compose.yml" exec -T backup sh -c 'PGPASSWORD=$(cat /run/secrets/backup_db_password) psql -X -q -h postgres -U triagepilot_backup -d triagepilot -f /usr/local/bin/manifest.sql' | awk '{s+=$2} END {print s+0}')
dst_rows=$($D exec -i "$DRILL_PG" psql -X -q -U triagepilot -d triagepilot -f /dev/stdin < "$ROOT/deploy/prod/backup/manifest.sql" | awk '{s+=$2} END {print s+0}')
echo "DRILL live_source_rows_now=$src_rows restored_rows=$dst_rows"

rto=$("$PYB" -c "print(f'{$t_end-$t0:.1f}')")
echo "DRILL RTO_seconds=$rto (fetch + verify + decrypt + restore + manifest compare + migrations check)"
if [ $rc = 0 ] && [ $mrc = 0 ]; then echo "RESULT: PASS"; exit 0; else echo "RESULT: FAIL"; exit 1; fi
