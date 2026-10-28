#!/bin/sh
# WAL-G wrapper: credentials come from Docker secret files at call time, so nothing secret is in the server's environment,
# postgresql.conf or `ps`. Used as archive_command / restore_command and by the base-backup sidecar.
#   archive_command = '/usr/local/bin/walg.sh wal-push %p'
#   restore_command = '/usr/local/bin/walg.sh wal-fetch %f %p'
set -eu
export AWS_ACCESS_KEY_ID="${TP_WALG_S3_ACCESS_KEY:-tp-backup}"
AWS_SECRET_ACCESS_KEY=$(cat "${TP_WALG_S3_SECRET_FILE:-/run/secrets/minio_backup_secret_key}")
export AWS_SECRET_ACCESS_KEY
export AWS_ENDPOINT="${TP_WALG_S3_ENDPOINT:-http://minio:9000}"
export AWS_REGION="${TP_WALG_S3_REGION:-us-east-1}"
export AWS_S3_FORCE_PATH_STYLE=true
export WALG_S3_PREFIX="${TP_WALG_S3_PREFIX:-s3://tp-backups/wal-g}"
# client-side encryption (libsodium, symmetric: the database host holds the key; keep a copy offline/KMS for restores)
export WALG_LIBSODIUM_KEY_PATH="${TP_WALG_KEY_FILE:-/run/secrets/walg_libsodium_key}"
export WALG_LIBSODIUM_KEY_TRANSFORM=hex
export WALG_COMPRESSION_METHOD=zstd
export WALG_UPLOAD_CONCURRENCY=4 WALG_DOWNLOAD_CONCURRENCY=4
export PGHOST="${PGHOST:-/var/run/postgresql}" PGUSER="${PGUSER:-triagepilot}" PGDATABASE="${PGDATABASE:-triagepilot}"
exec /usr/local/bin/wal-g "$@"
