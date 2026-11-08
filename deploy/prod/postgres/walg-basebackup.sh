#!/bin/sh
# Base-backup scheduler (sidecar sharing the data volume read-only): a WAL-G full backup at start (after
# TP_WALG_INITIAL_DELAY_S) and then every TP_WALG_FULL_INTERVAL_S, keeping TP_WALG_RETAIN_FULL full backups (and the WAL
# they need). Continuous WAL archiving runs in the postgres server itself (archive_command), so the RPO is bounded by
# archive_timeout, not by this schedule. `walg-basebackup.sh once` takes one backup and exits.
set -u
PGDATA=${PGDATA:-/var/lib/postgresql/data}
export PGHOST=${TP_WALG_PGHOST:-postgres} PGPORT=5432 PGUSER=triagepilot PGDATABASE=triagepilot
PGPASSWORD=$(cat "${TP_DB_OWNER_PASSWORD_FILE:-/run/secrets/postgres_owner_password}"); export PGPASSWORD
# Record the run in platform_status (migration 0051, owner role; the API only reads it: GET /v1/admin/platform-status). A failed record never fails the backup.
record() {  # record true|false SECONDS
  list=$(/usr/local/bin/walg.sh backup-list --json 2>/dev/null) || list='[]'
  [ -n "$list" ] || list='[]'
  psql -q -v ON_ERROR_STOP=1 -v ok="$1" -v dur="$2" -v list="$list" >/dev/null <<'SQL' || echo "could not record the run in platform_status" >&2
INSERT INTO platform_status (key, value, updated_at)
SELECT 'walg_base_backup', jsonb_strip_nulls(jsonb_build_object('last_run_at', to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), 'last_run_succeeded', (:'ok')::boolean)
  || CASE WHEN :'ok' = 'true' THEN jsonb_build_object('last_success_at', to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), 'duration_s', (:'dur')::int,
       'backup_name', (SELECT e->>'backup_name' FROM jsonb_array_elements(:'list'::jsonb) e ORDER BY e->>'time' DESC NULLS LAST LIMIT 1)) ELSE '{}'::jsonb END), now()
ON CONFLICT (key) DO UPDATE SET value = platform_status.value || EXCLUDED.value, updated_at = now();
SQL
}
run() {
  t0=$(date +%s)
  if /usr/local/bin/walg.sh backup-push "$PGDATA"; then
    /usr/local/bin/walg.sh delete retain FULL "${TP_WALG_RETAIN_FULL:-7}" --confirm >/dev/null 2>&1 || true
    record true "$(( $(date +%s) - t0 ))"
    echo "walg base backup ok in $(( $(date +%s) - t0 ))s"
    return 0
  fi
  record false "$(( $(date +%s) - t0 ))"
  echo "walg base backup FAILED" >&2
  return 1
}
if [ "${1:-}" = once ]; then run; exit $?; fi
sleep "${TP_WALG_INITIAL_DELAY_S:-60}"
while :; do run || true; sleep "${TP_WALG_FULL_INTERVAL_S:-86400}"; done
