#!/bin/sh
# Generates every secret the prod stack needs into deploy/prod/secrets/ (git-ignored). Idempotent: an existing file is
# never overwritten (use --rotate NAME to replace one). Values are never printed.
#
#   sh deploy/prod/init-secrets.sh            # create missing secrets
#   sh deploy/prod/init-secrets.sh --list     # names + sizes only
#   sh deploy/prod/init-secrets.sh --rotate redis_password
#
# Needs: openssl (or /dev/urandom + od), and for the backup encryption key either `age-keygen` on PATH or Docker.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DIR="$HERE/secrets"
umask 077
mkdir -p "$DIR"
chmod 700 "$DIR" 2>/dev/null || true

rand_hex() {  # $1 = bytes
  if command -v openssl >/dev/null 2>&1; then openssl rand -hex "$1"; else od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; fi
}

# A password that satisfies Wazuh's API policy (upper, lower, digit, symbol; 8-64 chars) and stays URL-safe.
policy_password() { printf 'Tp%s.%s9' "$(rand_hex 12)" "$(rand_hex 6 | tr 'a-f' 'A-F')"; }

put() {  # put NAME VALUE  (only when missing)
  f="$DIR/$1"
  if [ -s "$f" ]; then return 0; fi
  printf '%s' "$2" > "$f"
  # readable by the containers' non-root users (bind-mounted as Docker secrets); the directory itself stays 0700
  chmod 644 "$f" 2>/dev/null || true
  echo "created secrets/$1"
}

case "${1:-}" in
  --list)
    for f in "$DIR"/*; do [ -f "$f" ] && printf '%-32s %4s bytes\n' "$(basename "$f")" "$(wc -c < "$f" | tr -d ' ')"; done
    exit 0 ;;
  --rotate)
    [ -n "${2:-}" ] || { echo "usage: $0 --rotate NAME" >&2; exit 2; }
    rm -f "$DIR/$2"; echo "removed secrets/$2; regenerating (restart the services that use it)" ;;
esac

# --- database roles (hex: URL-safe inside connection strings)
put postgres_owner_password "$(rand_hex 32)"   # schema owner (migrations only)
put app_db_password "$(rand_hex 32)"           # non-owner runtime role: RLS applies
put backup_db_password "$(rand_hex 32)"        # BYPASSRLS read-only role used by pg_dump
put monitor_db_password "$(rand_hex 32)"       # pg_monitor role for postgres-exporter
put redis_password "$(rand_hex 32)"
# --- application signing/encryption keys (all different; >= 32 chars; checked by the API's prod profile)
put jwt_secret "$(rand_hex 48)"
put run_token_secret "$(rand_hex 48)"
put secrets_key "$(rand_hex 48)"
put metrics_token "$(rand_hex 32)"             # bearer Prometheus presents to the API /metrics
put walg_libsodium_key "$(rand_hex 32)"        # WAL-G client-side encryption key (hex, 32 bytes): keep an offline copy
put pdf_renderer_password "$(rand_hex 24)"     # basic auth between the API and the PDF renderer
# --- object storage (MinIO stand-in for S3)
put minio_root_password "$(rand_hex 32)"
put minio_backup_secret_key "$(rand_hex 32)"
put minio_app_secret_key "$(rand_hex 32)"
# --- identity provider (Keycloak stand-in)
put keycloak_admin_password "$(rand_hex 24)"
put keycloak_api_client_secret "$(rand_hex 32)"
put keycloak_test_user_password "$(policy_password)"
# --- observability
put grafana_admin_password "$(rand_hex 24)"
# --- connector targets
put elastic_password "$(rand_hex 24)"
put elastic_triagepilot_password "$(rand_hex 24)"
put wazuh_api_password "$(policy_password)"
put wazuh_ar_password "$(policy_password)"     # Wazuh API user `tp-ar`: active-response ONLY (RBAC role created by wazuh-setup); used by TriagePilot's wazuh_response connector
put wazuh_logtest_password "$(policy_password)"  # Wazuh API user `tp-logtest`: logtest:run ONLY (lane DATA's --through-wazuh); never tp-ar
put wazuh_indexer_admin_password "$(policy_password)"   # Wazuh indexer `admin` (operations only), used when docker-compose.indexer-security.yml is applied
put wazuh_indexer_reader_password "$(policy_password)"  # indexer user `tp-reader`: read wazuh-alerts-* (TriagePilot's wazuh connector)
put wazuh_indexer_writer_password "$(policy_password)"  # indexer user `tp-filebeat`: write wazuh-* (the manager's Filebeat, the replay tooling)
put wazuh_authd_password "$(rand_hex 24)"      # agent enrollment password (authd use_password yes): without it anything on the backend network could register an agent
# --- load test accounts (only used by docker-compose.loadtest.yml)
put loadtest_password "$(rand_hex 24)"
# --- agent telemetry collector (compose profile `agent`): the password of the tenant service account (role ingest_service) the collector signs in as; create that account through the API with this value
put agent_collector_password "$(rand_hex 24)"

# --- backup encryption: an age X25519 key pair. The backup job only gets the PUBLIC recipient; the identity (private key)
#     is needed only to restore and should live offline / in your KMS in production.
if [ ! -s "$DIR/backup_age_identity" ]; then
  if command -v age-keygen >/dev/null 2>&1; then
    age-keygen -o "$DIR/backup_age_identity" 2>/dev/null
  else
    D=${DOCKER:-docker}
    img=${TP_AGE_IMAGE:-tp-prod-backup:local}
    if ! $D image inspect "$img" >/dev/null 2>&1; then img=public.ecr.aws/docker/library/alpine:3.22.2; pre="apk add -q --no-cache age >/dev/null &&"; else pre=""; fi
    $D run --rm --network "${TP_AGE_NETWORK:-bridge}" --entrypoint /bin/sh "$img" -c "$pre age-keygen 2>/dev/null" > "$DIR/backup_age_identity"
  fi
  chmod 600 "$DIR/backup_age_identity" 2>/dev/null || true
  echo "created secrets/backup_age_identity"
fi
if [ ! -s "$DIR/backup_age_recipient" ]; then
  sed -n 's/^# public key: //p' "$DIR/backup_age_identity" | tr -d '\r\n' > "$DIR/backup_age_recipient"
  [ -s "$DIR/backup_age_recipient" ] || { echo "could not derive the age recipient" >&2; exit 1; }
  chmod 644 "$DIR/backup_age_recipient" 2>/dev/null || true
  echo "created secrets/backup_age_recipient"
fi
# non-secret settings: start from the example once
if [ ! -f "$HERE/.env" ]; then cp "$HERE/.env.example" "$HERE/.env"; echo "created deploy/prod/.env from .env.example"; fi
# the identity is mounted only into the restore drill container, which runs as root, so 0600 is fine
echo "secrets ready in deploy/prod/secrets/ ($(ls "$DIR" | wc -l | tr -d ' ') files; values not shown)"
