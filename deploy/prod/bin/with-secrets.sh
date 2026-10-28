#!/bin/sh
# Entrypoint wrapper: turns Docker secret FILES into the environment variables the application reads, then execs the
# command. Nothing secret is ever placed in the compose file, the image or `docker inspect` output.
#
#   NAME_FILE=/run/secrets/x   ->  export NAME="$(cat /run/secrets/x)"; unset NAME_FILE
#   TP_APP_DB_PASSWORD         ->  TP_DATABASE_URL            (runtime role, RLS applies)
#   TP_DB_OWNER_PASSWORD       ->  TP_MIGRATION_DATABASE_URL  (schema owner, migrate job only)
#   TP_REDIS_PASSWORD          ->  TP_REDIS_URL
# The password variables are unset again once the URLs are built.
# (Requested from the backend: native *_FILE support in Settings, which would make this wrapper unnecessary.)
set -eu

for var in $(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)_FILE=.*/\1/p'); do
  file=$(printenv "${var}_FILE")
  [ -r "$file" ] || { echo "with-secrets: ${var}_FILE points at an unreadable file" >&2; exit 1; }
  val=$(cat "$file")
  export "$var=$val"
  unset "${var}_FILE"
done

DB_HOST=${TP_DB_HOST:-postgres}
DB_PORT=${TP_DB_PORT:-5432}
DB_NAME=${TP_DB_NAME:-triagepilot}
if [ -n "${TP_APP_DB_PASSWORD:-}" ]; then
  export TP_DATABASE_URL="postgresql://${TP_APP_DB_USER:-triagepilot_app}:${TP_APP_DB_PASSWORD}@${DB_HOST}:${DB_PORT}/${DB_NAME}"
  unset TP_APP_DB_PASSWORD
fi
if [ -n "${TP_DB_OWNER_PASSWORD:-}" ]; then
  export TP_MIGRATION_DATABASE_URL="postgresql://${TP_DB_OWNER_USER:-triagepilot}:${TP_DB_OWNER_PASSWORD}@${DB_HOST}:${DB_PORT}/${DB_NAME}"
  unset TP_DB_OWNER_PASSWORD
fi
if [ -n "${TP_REDIS_PASSWORD:-}" ]; then
  export TP_REDIS_URL="redis://:${TP_REDIS_PASSWORD}@${TP_REDIS_HOST:-redis}:6379/0"
  unset TP_REDIS_PASSWORD
fi
exec "$@"
