#!/bin/sh
# Base-backup scheduler (sidecar sharing the data volume read-only): a WAL-G full backup at start (after
# TP_WALG_INITIAL_DELAY_S) and then every TP_WALG_FULL_INTERVAL_S, keeping TP_WALG_RETAIN_FULL full backups (and the WAL
# they need). Continuous WAL archiving runs in the postgres server itself (archive_command), so the RPO is bounded by
# archive_timeout, not by this schedule. `walg-basebackup.sh once` takes one backup and exits.
set -u
PGDATA=${PGDATA:-/var/lib/postgresql/data}
export PGHOST=${TP_WALG_PGHOST:-postgres} PGPORT=5432 PGUSER=triagepilot PGDATABASE=triagepilot
PGPASSWORD=$(cat "${TP_DB_OWNER_PASSWORD_FILE:-/run/secrets/postgres_owner_password}"); export PGPASSWORD
run() {
  t0=$(date +%s)
  if /usr/local/bin/walg.sh backup-push "$PGDATA"; then
    /usr/local/bin/walg.sh delete retain FULL "${TP_WALG_RETAIN_FULL:-7}" --confirm >/dev/null 2>&1 || true
    echo "walg base backup ok in $(( $(date +%s) - t0 ))s"
    return 0
  fi
  echo "walg base backup FAILED" >&2
  return 1
}
if [ "${1:-}" = once ]; then run; exit $?; fi
sleep "${TP_WALG_INITIAL_DELAY_S:-60}"
while :; do run || true; sleep "${TP_WALG_FULL_INTERVAL_S:-86400}"; done
