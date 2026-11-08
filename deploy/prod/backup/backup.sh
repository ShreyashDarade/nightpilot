#!/bin/sh
# One encrypted, verified backup of the TriagePilot database to S3 (MinIO stand-in), then retention.
#
#  * pg_dump (custom format) runs inside an exported REPEATABLE READ snapshot, and the per-table row-count/hash manifest
#    is computed in that same snapshot, so the manifest describes exactly what the dump contains.
#  * The dump is streamed through `age` to the public recipient key: the backup job can't decrypt its own backups.
#  * Uploads <prefix>/tp-<ts>.dump.age + .manifest.txt + .meta (sha256, size, schema head); deletes objects older than
#    TP_BACKUP_RETENTION_DAYS; writes Prometheus metrics consumed by the BackupFailed / BackupStale alerts.
# Prints the object key of the dump on success (last line of stdout). Exit code != 0 on any failure.
set -eu
set -o pipefail

W=${TP_BACKUP_WORKDIR:-/work}
M="$W/metrics"
mkdir -p "$W" "$M"
BUCKET=${TP_BACKUP_BUCKET:-tp-backups}
PREFIX=${TP_BACKUP_PREFIX:-postgres}
DAYS=${TP_BACKUP_RETENTION_DAYS:-14}
export PGHOST=${PGHOST:-postgres} PGPORT=${PGPORT:-5432} PGDATABASE=${PGDATABASE:-triagepilot} PGUSER=${PGUSER:-triagepilot_backup}
PGPASSWORD=$(cat "${TP_BACKUP_DB_PASSWORD_FILE:?}")
export PGPASSWORD
RECIPIENT=$(cat "${TP_BACKUP_AGE_RECIPIENT_FILE:?}")
S3_SECRET=$(cat "${TP_S3_SECRET_KEY_FILE:?}")
# S3 client: rclone, remote `tp` from the environment (TP_S3_PROVIDER: Other = MinIO and most S3 clones, AWS for Amazon S3)
export RCLONE_CONFIG_TP_TYPE=s3 RCLONE_CONFIG_TP_PROVIDER="${TP_S3_PROVIDER:-Other}" RCLONE_CONFIG_TP_ENDPOINT="${TP_S3_ENDPOINT:-http://minio:9000}" \
  RCLONE_CONFIG_TP_ACCESS_KEY_ID="${TP_S3_ACCESS_KEY:?}" RCLONE_CONFIG_TP_SECRET_ACCESS_KEY="$S3_SECRET" RCLONE_CONFIG_TP_ENV_AUTH=false RCLONE_CONFIG_TP_NO_CHECK_BUCKET=true \
  RCLONE_LOG_LEVEL=ERROR RCLONE_CONFIG=/dev/null

metric() {  # metric NAME VALUE  (keeps the other lines)
  f="$M/metrics"; touch "$f"
  grep -v "^$1 " "$f" > "$f.tmp" 2>/dev/null || true
  echo "$1 $2" >> "$f.tmp"; mv "$f.tmp" "$f"
}

if [ "${1:-}" = "--dump-with-snapshot" ]; then  # called by psql (\!) while the snapshot transaction is open
  snap=$(tr -d ' \r\n' < "$W/snap")
  if pg_dump --format=custom --compress=6 --snapshot="$snap" --no-password | age -r "$RECIPIENT" -o "$W/dump.age"; then
    echo ok > "$W/dump.status"
  else
    echo fail > "$W/dump.status"
  fi
  exit 0
fi

start=$(date +%s)
metric tp_backup_last_run_timestamp_seconds "$start"
fail() {
  echo "backup FAILED: $1" >&2
  metric tp_backup_last_run_success 0
  metric tp_backup_failures_total "$(( $(sed -n 's/^tp_backup_failures_total //p' "$M/metrics" 2>/dev/null || echo 0) + 1 ))"
  rm -f "$W/dump.age" "$W/snap" "$W/dump.status"
  exit 1
}
rm -f "$W/dump.age" "$W/dump.status" "$W/manifest.txt"
ts=$(date -u +%Y%m%dT%H%M%SZ)
key="$PREFIX/tp-$ts"

psql -X -q -v ON_ERROR_STOP=1 --no-password > /dev/null <<SQL || fail "snapshot/manifest transaction failed"
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
\pset tuples_only on
\pset format unaligned
SELECT pg_export_snapshot() \g $W/snap
\! /usr/local/bin/backup.sh --dump-with-snapshot
\o $W/manifest.txt
\i /usr/local/bin/manifest.sql
\o
COMMIT;
SQL
[ "$(cat "$W/dump.status" 2>/dev/null)" = ok ] || fail "pg_dump | age failed"
[ -s "$W/manifest.txt" ] || fail "empty manifest"
head=$(psql -X -At --no-password -c "SELECT version_num FROM alembic_version" 2>/dev/null || echo unknown)
sha=$(sha256sum "$W/dump.age" | cut -d' ' -f1)
size=$(wc -c < "$W/dump.age" | tr -d ' ')
tables=$(wc -l < "$W/manifest.txt" | tr -d ' ')
rows=$(awk '{s+=$2} END {print s+0}' "$W/manifest.txt")
printf 'created_at=%s\nsha256=%s\nsize_bytes=%s\nalembic_head=%s\ntables=%s\nrows=%s\nencryption=age-x25519\nformat=pg_dump-custom\n' \
  "$ts" "$sha" "$size" "$head" "$tables" "$rows" > "$W/meta"

rclone copyto "$W/dump.age" "tp:$BUCKET/$key.dump.age" > /dev/null || fail "upload of the dump failed"
rclone copyto "$W/manifest.txt" "tp:$BUCKET/$key.manifest.txt" > /dev/null || fail "upload of the manifest failed"
rclone copyto "$W/meta" "tp:$BUCKET/$key.meta" > /dev/null || fail "upload of the metadata failed"
# read-back check: the stored object has the hash we computed
remote=$(rclone cat "tp:$BUCKET/$key.dump.age" | sha256sum | cut -d' ' -f1) || fail "read-back failed"
[ "$remote" = "$sha" ] || fail "read-back hash mismatch"
rm -f "$W/dump.age"

deleted=0
if [ "$DAYS" -gt 0 ]; then
  deleted=$(rclone delete --min-age "${DAYS}d" --log-level INFO "tp:$BUCKET/$PREFIX/" 2>&1 | grep -c ": Deleted$" || true)
fi
end=$(date +%s)
metric tp_backup_last_run_success 1
metric tp_backup_last_success_timestamp_seconds "$end"
metric tp_backup_duration_seconds "$((end - start))"
metric tp_backup_size_bytes "$size"
metric tp_backup_rows "$rows"
metric tp_backup_retention_deleted_objects "$deleted"
echo "backup ok: $tables tables, $rows rows, $size bytes encrypted, sha256 ${sha%"${sha#????????????}"}..., $((end - start))s, retention removed $deleted object(s)" >&2
echo "$BUCKET/$key.dump.age"
