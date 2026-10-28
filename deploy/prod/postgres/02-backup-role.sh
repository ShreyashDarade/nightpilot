#!/bin/sh
# Creates two least-privilege roles (passwords from Docker secret files, never from the environment):
#  * triagepilot_backup  - pg_dump. Tenant tables use FORCE ROW LEVEL SECURITY, so it needs BYPASSRLS to see every row;
#                          it can read everything (pg_read_all_data) and write nothing (read-only by default).
#  * triagepilot_monitor - postgres-exporter. pg_monitor only: statistics views, no table data.
set -eu
bpw=$(cat "${TP_BACKUP_DB_PASSWORD_FILE:?TP_BACKUP_DB_PASSWORD_FILE must be set}")
mpw=$(cat "${TP_MONITOR_DB_PASSWORD_FILE:?TP_MONITOR_DB_PASSWORD_FILE must be set}")
psql -v ON_ERROR_STOP=1 -v bpw="$bpw" -v mpw="$mpw" --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'triagepilot_backup') THEN
    CREATE ROLE triagepilot_backup LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'triagepilot_monitor') THEN
    CREATE ROLE triagepilot_monitor LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END $$;
SELECT format('ALTER ROLE triagepilot_backup PASSWORD %L', :'bpw') \gexec
SELECT format('ALTER ROLE triagepilot_monitor PASSWORD %L', :'mpw') \gexec
GRANT pg_read_all_data TO triagepilot_backup;
ALTER ROLE triagepilot_backup SET default_transaction_read_only = on;
GRANT pg_monitor TO triagepilot_monitor;
SQL
