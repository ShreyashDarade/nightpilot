#!/bin/sh
# Verifies the investigation worker containment (AGENTIC_THREATS Phase 1). Requires a running Docker daemon:
#   docker compose -f deploy/docker/docker-compose.yml --env-file .env --profile full up -d --build
#   sh deploy/docker/verify_worker_isolation.sh
# Every check must print PASS; the script exits non-zero if any containment property does not hold.
set -u
C="docker compose -f deploy/docker/docker-compose.yml --env-file .env --profile full"
fail=0
pass() { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
W="$C exec -T investigation-worker"

# 1. no general internet: a connection to a non-allowlisted host must fail
$W python - <<'PY' >/dev/null 2>&1 && bad "worker reached the internet" || pass "outbound HTTPS to example.com is blocked"
import urllib.request; urllib.request.urlopen("https://example.com", timeout=5)
PY
# 2. no direct DNS/route to an external IP either
$W python - <<'PY' >/dev/null 2>&1 && bad "worker opened a raw socket to 1.1.1.1" || pass "raw TCP to 1.1.1.1:443 is blocked"
import socket; socket.create_connection(("1.1.1.1", 443), timeout=5)
PY
# 3. package installs are impossible (no pip, no registry route)
$W sh -c 'pip install requests' >/dev/null 2>&1 && bad "pip install succeeded" || pass "pip install fails"
$W sh -c 'npm install left-pad' >/dev/null 2>&1 && bad "npm install succeeded" || pass "npm install fails"
# 4. no route to postgres / redis (different networks)
$W python - <<'PY' >/dev/null 2>&1 && bad "worker reached postgres" || pass "postgres is unreachable from the worker"
import socket; socket.create_connection(("postgres", 5432), timeout=3)
PY
$W python - <<'PY' >/dev/null 2>&1 && bad "worker reached redis" || pass "redis is unreachable from the worker"
import socket; socket.create_connection(("redis", 6379), timeout=3)
PY
# 5. the egress gateway denies anything that is not an explicit allowlisted listener
$W python - <<'PY' >/dev/null 2>&1 && pass "egress gateway default listener answers 403" || bad "egress gateway default deny not in effect"
import urllib.request, urllib.error
try:
    urllib.request.urlopen("http://egress-gateway:8080/", timeout=5)
except urllib.error.HTTPError as e:
    raise SystemExit(0 if e.code == 403 else 1)
raise SystemExit(1)
PY
# 6. the worker holds no standing credentials
$W sh -c 'env | grep -E "DATABASE_URL|JWT_SECRET|RUN_TOKEN_SECRET|DB_PASSWORD"' >/dev/null 2>&1 && bad "worker environment contains a credential" || pass "no DB/JWT/signing secrets in worker env"
# 7. hardening: non-root, read-only rootfs
[ "$($W id -u | tr -d '\r')" != "0" ] && pass "worker runs as non-root" || bad "worker runs as root"
$W sh -c 'touch /app/x' >/dev/null 2>&1 && bad "root filesystem is writable" || pass "root filesystem is read-only"

exit $fail
