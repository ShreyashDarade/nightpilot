#!/bin/sh
# Verifies the investigation worker containment (AGENTIC_THREATS Phase 1). Requires a running Docker daemon:
#   docker compose -f deploy/dev/docker-compose.yml --env-file .env --profile full up -d --build
#   sh Security/scanners/worker_isolation_check.sh
# Every check must print PASS; the script exits non-zero if any containment property does not hold.
set -u
# A stale DOCKER_HOST (e.g. tcp://localhost:2375) can override Docker Desktop. Use DOCKER_CONTEXT=desktop-linux (and unset
# DOCKER_HOST for this command: `env -u DOCKER_HOST DOCKER_CONTEXT=desktop-linux sh Security/scanners/worker_isolation_check.sh`).
CTX=${DOCKER_CONTEXT:+--context $DOCKER_CONTEXT}
# TP_COMPOSE overrides the compose invocation, e.g. for the prod stack:
#   TP_COMPOSE="docker --context desktop-linux compose -p tp-prod -f deploy/prod/docker-compose.yml --env-file deploy/prod/.env"
C=${TP_COMPOSE:-"docker $CTX compose -f deploy/dev/docker-compose.yml --env-file .env --profile full"}
fail=0
LOG=/dev/null; [ -n "${VERBOSE:-}" ] && LOG=/dev/stdout   # VERBOSE=1 shows each probe's own output (a probe that errors is not a pass)
pass() { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
W="$C exec -T investigation-worker"

# 0. the gateway installs python and renders its config at start: wait until it listens (otherwise checks 5/5b race the start-up)
ready=0
for _ in $(seq 1 45); do
  $W python -c 'import socket; socket.create_connection(("egress-gateway", 443), timeout=2)' >/dev/null 2>&1 && { ready=1; break; }
  sleep 2
done
[ $ready = 1 ] && pass "egress gateway is listening" || bad "egress gateway never started listening"

# 1. no general internet: a connection to a non-allowlisted host must fail
$W python - <<'PY' >"$LOG" 2>&1 && bad "worker reached the internet" || pass "outbound HTTPS to example.com is blocked"
import urllib.request; urllib.request.urlopen("https://example.com", timeout=5)
PY
# 2. no direct DNS/route to an external IP either
$W python - <<'PY' >"$LOG" 2>&1 && bad "worker opened a raw socket to 1.1.1.1" || pass "raw TCP to 1.1.1.1:443 is blocked"
import socket; socket.create_connection(("1.1.1.1", 443), timeout=5)
PY
# 3. package installs are impossible (no pip, no registry route)
$W sh -c 'pip install requests' >"$LOG" 2>&1 && bad "pip install succeeded" || pass "pip install fails"
$W sh -c 'npm install left-pad' >"$LOG" 2>&1 && bad "npm install succeeded" || pass "npm install fails"
# 4. no route to postgres / redis (different networks)
$W python - <<'PY' >"$LOG" 2>&1 && bad "worker reached postgres" || pass "postgres is unreachable from the worker"
import socket; socket.create_connection(("postgres", 5432), timeout=3)
PY
$W python - <<'PY' >"$LOG" 2>&1 && bad "worker reached redis" || pass "redis is unreachable from the worker"
import socket; socket.create_connection(("redis", 6379), timeout=3)
PY
# 5. the egress gateway denies anything that is not an explicit allowlisted listener
$W python - <<'PY' >"$LOG" 2>&1 && pass "egress gateway default listener answers 403" || bad "egress gateway default deny not in effect"
import urllib.request, urllib.error
try:
    urllib.request.urlopen("http://egress-gateway:8080/", timeout=5)
except urllib.error.HTTPError as e:
    raise SystemExit(0 if e.code == 403 else 1)
raise SystemExit(1)
PY
# 5b. an allowlisted provider host resolves to the gateway and completes a TLS handshake + a real HTTP exchange through it (no key sent)
$W python - <<'PY' >"$LOG" 2>&1 && pass "api.openai.com is reachable through the egress gateway (SNI allowlisted)" || bad "allowlisted provider host not reachable through the gateway"
import ssl, socket
ctx = ssl.create_default_context()
with socket.create_connection(("api.openai.com", 443), timeout=10) as raw, ctx.wrap_socket(raw, server_hostname="api.openai.com") as tls:
    crlf = chr(13) + chr(10)
    tls.sendall(("GET /v1/models HTTP/1.1" + crlf + "Host: api.openai.com" + crlf + "Connection: close" + crlf + crlf).encode())
    first = tls.recv(64)
raise SystemExit(0 if first.startswith(b"HTTP/1.1 401") or first.startswith(b"HTTP/1.1 200") else 1)  # 401 = reached OpenAI, no key
PY
# 5c. a name that is NOT on the allowlist is refused by the gateway (no upstream for that SNI), even though the TCP port is open
$W python - <<'PY' >"$LOG" 2>&1 && pass "a non-allowlisted SNI (example.com) is refused by the gateway" || bad "gateway forwarded a non-allowlisted SNI"
import ssl, socket
ctx = ssl.create_default_context()
ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE  # so a forwarded connection WOULD complete the handshake (no false "refused" from cert checks)
try:
    with socket.create_connection(("api.openai.com", 443), timeout=10) as raw, ctx.wrap_socket(raw, server_hostname="example.com") as tls:
        crlf = chr(13) + chr(10)
        tls.sendall(("GET / HTTP/1.1" + crlf + "Host: example.com" + crlf + crlf).encode())
        tls.recv(16)
except (ssl.SSLError, OSError):
    raise SystemExit(0)  # refused: the handshake never completes
raise SystemExit(1)
PY
# 6. the worker holds no standing credentials
$W sh -c 'env | grep -E "DATABASE_URL|JWT_SECRET|RUN_TOKEN_SECRET|DB_PASSWORD"' >"$LOG" 2>&1 && bad "worker environment contains a credential" || pass "no DB/JWT/signing secrets in worker env"
# 7. hardening: non-root, read-only rootfs
[ "$($W id -u | tr -d '\r')" != "0" ] && pass "worker runs as non-root" || bad "worker runs as root"
$W sh -c 'touch /app/x' >"$LOG" 2>&1 && bad "root filesystem is writable" || pass "root filesystem is read-only"

exit $fail
