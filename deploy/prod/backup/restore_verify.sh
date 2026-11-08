#!/bin/sh
# Restore drill, container side: fetch -> verify sha256 -> decrypt -> pg_restore into a FRESH Postgres -> recompute the
# per-table row-count/hash manifest on the restored database and compare it with the manifest taken in the source snapshot.
# Prints machine-readable lines (DRILL key=value) and exits non-zero on any mismatch.
#   env: TP_DRILL_OBJECT (bucket/key.dump.age or "latest"), TP_DRILL_PGHOST, TP_DRILL_PGPASSWORD_FILE,
#        TP_BACKUP_AGE_IDENTITY_FILE, TP_S3_ACCESS_KEY, TP_S3_SECRET_KEY_FILE, TP_S3_ENDPOINT
set -eu
set -o pipefail
up() { awk '{print $1}' /proc/uptime; }
W=/work; mkdir -p "$W"
S3_SECRET=$(cat "${TP_S3_SECRET_KEY_FILE:?}")
export RCLONE_CONFIG_TP_TYPE=s3 RCLONE_CONFIG_TP_PROVIDER="${TP_S3_PROVIDER:-Other}" RCLONE_CONFIG_TP_ENDPOINT="${TP_S3_ENDPOINT:-http://minio:9000}" \
  RCLONE_CONFIG_TP_ACCESS_KEY_ID="${TP_S3_ACCESS_KEY:?}" RCLONE_CONFIG_TP_SECRET_ACCESS_KEY="$S3_SECRET" RCLONE_CONFIG_TP_ENV_AUTH=false RCLONE_CONFIG_TP_NO_CHECK_BUCKET=true \
  RCLONE_LOG_LEVEL=ERROR RCLONE_CONFIG=/dev/null
BUCKET=${TP_BACKUP_BUCKET:-tp-backups}; PREFIX=${TP_BACKUP_PREFIX:-postgres}
obj=${TP_DRILL_OBJECT:-latest}
if [ "$obj" = latest ]; then
  name=$(rclone lsf "tp:$BUCKET/$PREFIX/" | sed -n 's/^\(tp-[0-9TZ]*\.dump\.age\)$/\1/p' | sort | tail -1)
  [ -n "$name" ] || { echo "DRILL error=no-backup-found"; exit 1; }
  obj="$BUCKET/$PREFIX/$name"
fi
base=${obj%.dump.age}
t0=$(up)
rclone copyto "tp:$obj" "$W/dump.age" >/dev/null
rclone copyto "tp:$base.manifest.txt" "$W/source.manifest.txt" >/dev/null
rclone copyto "tp:$base.meta" "$W/meta" >/dev/null
t_fetch=$(up)
want=$(sed -n 's/^sha256=//p' "$W/meta"); got=$(sha256sum "$W/dump.age" | cut -d' ' -f1)
[ "$want" = "$got" ] && echo "DRILL sha256=match" || { echo "DRILL sha256=MISMATCH"; exit 1; }
age -d -i "${TP_BACKUP_AGE_IDENTITY_FILE:?}" -o "$W/dump" "$W/dump.age"
rm -f "$W/dump.age"
t_decrypt=$(up)

export PGHOST=${TP_DRILL_PGHOST:?} PGUSER=triagepilot PGDATABASE=triagepilot
PGPASSWORD=$(cat "${TP_DRILL_PGPASSWORD_FILE:?}"); export PGPASSWORD
for i in $(seq 1 60); do pg_isready -q && break; sleep 1; done
pg_restore --exit-on-error --no-password --dbname=triagepilot "$W/dump" 2> "$W/restore.err" || { echo "DRILL pg_restore=FAILED"; sed 's/^/  /' "$W/restore.err" | head -20; exit 1; }
rm -f "$W/dump"
t_restore=$(up)
echo "DRILL pg_restore=ok"
psql -X -q -v ON_ERROR_STOP=1 --no-password -f /usr/local/bin/manifest.sql > "$W/restored.manifest.txt"
t_verify=$(up)

tables=$(wc -l < "$W/source.manifest.txt" | tr -d ' ')
rows=$(awk '{s+=$2} END {print s+0}' "$W/source.manifest.txt")
rrows=$(awk '{s+=$2} END {print s+0}' "$W/restored.manifest.txt")
if diff "$W/source.manifest.txt" "$W/restored.manifest.txt" > "$W/diff.txt"; then
  echo "DRILL manifest=match tables=$tables source_rows=$rows restored_rows=$rrows"
  ok=1
else
  echo "DRILL manifest=MISMATCH tables=$tables source_rows=$rows restored_rows=$rrows"; sed 's/^/  /' "$W/diff.txt" | head -30
  ok=0
fi
echo "DRILL object=$obj"
echo "DRILL source_alembic_head=$(sed -n 's/^alembic_head=//p' "$W/meta") backup_created_at=$(sed -n 's/^created_at=//p' "$W/meta") encrypted_bytes=$(sed -n 's/^size_bytes=//p' "$W/meta")"
awk -v a="$t0" -v b="$t_fetch" -v c="$t_decrypt" -v d="$t_restore" -v e="$t_verify" 'BEGIN {
  printf "DRILL seconds_fetch=%.2f seconds_decrypt=%.2f seconds_restore=%.2f seconds_verify=%.2f seconds_total=%.2f\n", b-a, c-b, d-c, e-d, e-a }'
[ "$ok" = 1 ]
