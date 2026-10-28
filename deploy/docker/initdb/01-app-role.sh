#!/bin/sh
# Creates the NON-owner runtime role. RLS policies apply to it (the owner/superuser would bypass them).
# The password comes from the container environment; it is never written to the repo.
set -eu
# prod compose passes the password as a file (Docker secret) instead of an environment variable
if [ -z "${TP_APP_DB_PASSWORD:-}" ] && [ -n "${TP_APP_DB_PASSWORD_FILE:-}" ]; then TP_APP_DB_PASSWORD=$(cat "$TP_APP_DB_PASSWORD_FILE"); fi
: "${TP_APP_DB_PASSWORD:?TP_APP_DB_PASSWORD must be set}"
psql -v ON_ERROR_STOP=1 -v app_pw="$TP_APP_DB_PASSWORD" --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'triagepilot_app') THEN
    CREATE ROLE triagepilot_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END $$;
SELECT format('ALTER ROLE triagepilot_app PASSWORD %L', :'app_pw') \gexec
GRANT CONNECT ON DATABASE triagepilot TO triagepilot_app;
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
SQL
