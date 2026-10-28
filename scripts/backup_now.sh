#!/bin/sh
# Take an encrypted database backup right now, through the running prod stack's backup container (same code path as
# the schedule: snapshot-consistent pg_dump + manifest, age encryption, upload, read-back hash check, retention, metrics).
#
#   sh scripts/backup_now.sh             # prints the object key of the new backup on the last line
# Env: DOCKER (default `docker`), TP_COMPOSE_PROJECT (default tp-prod).
# Windows/Git Bash with a stale DOCKER_HOST:  DOCKER="env -u DOCKER_HOST docker --context desktop-linux" sh scripts/backup_now.sh
set -eu
D=${DOCKER:-docker}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
$D compose -p "${TP_COMPOSE_PROJECT:-tp-prod}" -f "$ROOT/deploy/prod/docker-compose.yml" exec -T backup /usr/local/bin/backup.sh
