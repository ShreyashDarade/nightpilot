#!/bin/sh
# Scheduled backups: one run TP_BACKUP_INITIAL_DELAY_S after start, then every TP_BACKUP_INTERVAL_S (default daily).
# Serves Prometheus metrics on :9188/metrics (busybox httpd, internal network only).
set -eu
W=${TP_BACKUP_WORKDIR:-/work}
mkdir -p "$W/metrics"
f="$W/metrics/metrics"
: > "$f"
echo "tp_backup_up 1" >> "$f"
echo "tp_backup_interval_seconds ${TP_BACKUP_INTERVAL_S:-86400}" >> "$f"
echo "tp_backup_retention_days ${TP_BACKUP_RETENTION_DAYS:-14}" >> "$f"

# Survive restarts: initialise "last success" from the newest object already in the bucket.
S3_SECRET=$(cat "${TP_S3_SECRET_KEY_FILE:?}")
export RCLONE_CONFIG_TP_TYPE=s3 RCLONE_CONFIG_TP_PROVIDER="${TP_S3_PROVIDER:-Other}" RCLONE_CONFIG_TP_ENDPOINT="${TP_S3_ENDPOINT:-http://minio:9000}" \
  RCLONE_CONFIG_TP_ACCESS_KEY_ID="${TP_S3_ACCESS_KEY:?}" RCLONE_CONFIG_TP_SECRET_ACCESS_KEY="$S3_SECRET" RCLONE_CONFIG_TP_ENV_AUTH=false RCLONE_CONFIG_TP_NO_CHECK_BUCKET=true \
  RCLONE_LOG_LEVEL=ERROR RCLONE_CONFIG=/dev/null
last=$(rclone lsf "tp:${TP_BACKUP_BUCKET:-tp-backups}/${TP_BACKUP_PREFIX:-postgres}/" 2>/dev/null | grep '\.meta$' | sed -n 's/.*tp-\([0-9TZ]*\)\.meta$/\1/p' | sort | tail -1 || true)
if [ -n "$last" ]; then
  epoch=$(date -u -D '%Y%m%dT%H%M%SZ' -d "$last" +%s 2>/dev/null || echo 0)
  [ "$epoch" -gt 0 ] && echo "tp_backup_last_success_timestamp_seconds $epoch" >> "$f"
fi
unset S3_SECRET RCLONE_CONFIG_TP_SECRET_ACCESS_KEY

httpd -f -p "${TP_BACKUP_METRICS_PORT:-9188}" -h "$W/metrics" &
sleep "${TP_BACKUP_INITIAL_DELAY_S:-60}"
while :; do
  /usr/local/bin/backup.sh > /dev/null || true   # failures are recorded in the metrics (alert BackupFailed)
  sleep "${TP_BACKUP_INTERVAL_S:-86400}"
done
