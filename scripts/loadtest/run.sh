#!/bin/sh
# Run the k6 load test (grafana/k6 container) against the running prod stack over TLS, then summarise it.
#
#   1. the prod stack, holding REAL data (fetch with scripts/datasets/datasets.py, replay with scripts/datasets/replay.py) and real Keycloak users:
#        docker compose -p tp-prod -f deploy/prod/docker-compose.yml up -d --build
#   2. export MGR_EMAIL=<soc_manager user> L2_EMAIL=<responder_l2 user> [MGR2_EMAIL=<a second tenant's manager>]
#      default sign-in (AUTH=local): the scan accounts, e.g. manager@a.scan.example / responder@a.scan.example / manager@b.scan.example, through
#      POST /v1/auth/login; their shared password is read from LOADTEST_PASSWORD_FILE (default deploy/prod/out/security/.scan-password).
#      AUTH=oidc signs in as Keycloak realm users instead (password file: LOADTEST_PASSWORD_FILE=deploy/prod/secrets/keycloak_test_user_password).
#      Run it where the docker CLI and the host paths agree (the WSL docker distro); `python3` is used when `python` is missing. The generator ingests the fetched Mordor telemetry (data/datasets/otrf-mordor), one real event per send.
#      sh scripts/loadtest/run.sh step                 # ingest staircase: what this machine sustains
#      EPS=500 sh scripts/loadtest/run.sh steady       # mixed load at EPS, 2x burst, recovery; exit 1 unless gate 5 passes
#      sh scripts/loadtest/gate.sh                      # the release-gate run in one command (stack + test + verdict)
#
# k6 joins the stack's `edge` network, where the public hostname resolves to Caddy, and verifies the certificate against
# Caddy's local CA root (exported from the caddy volume). Results: deploy/prod/out/<mode>.{csv,txt,md,json}
# Env: MGR_EMAIL, L2_EMAIL, MGR2_EMAIL, AUTH (local|oidc), LOADTEST_PASSWORD_FILE, DOCKER, TP_COMPOSE_PROJECT (tp-prod), K6_IMAGE, EPS, BATCH, STEADY_S, BURST_S, RECOVER_S, READ_RPS, KICKOFF_RPS,
#      HUNT_RPS, REPORT_PER_MIN, STEPS, STEP_S, TP_DOMAIN, TP_PUBLIC_URL
set -eu
MODE=${1:-steady}
D=${DOCKER:-docker}
P=${TP_COMPOSE_PROJECT:-tp-prod}
K6_IMAGE=${K6_IMAGE:-grafana/k6:1.1.0}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$ROOT/deploy/prod/out"; mkdir -p "$OUT" "$ROOT/deploy/prod/certs"
export MSYS_NO_PATHCONV=1
w() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
PY=python; command -v python >/dev/null 2>&1 || PY=python3
AUTH=${AUTH:-local}
case "$AUTH" in local|oidc) ;; *) echo "AUTH must be local or oidc" >&2; exit 2 ;; esac
if [ "$AUTH" = oidc ]; then PW_FILE=${LOADTEST_PASSWORD_FILE:-$ROOT/deploy/prod/secrets/keycloak_test_user_password}
else PW_FILE=${LOADTEST_PASSWORD_FILE:-$ROOT/deploy/prod/out/security/.scan-password}; fi
[ -f "$PW_FILE" ] || { echo "password file not found: $PW_FILE (set LOADTEST_PASSWORD_FILE)" >&2; exit 2; }
DOMAIN=${TP_DOMAIN:-triagepilot.localhost}
BASE=${TP_PUBLIC_URL:-https://$DOMAIN:8443}

$D compose -p "$P" -f "$ROOT/deploy/prod/docker-compose.yml" exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > "$ROOT/deploy/prod/certs/caddy-root.crt"
# the real telemetry the generator replays: every Mordor JSON-lines file that was fetched and extracted (container paths under /data)
EVENT_FILES=""
for f in "$ROOT"/data/datasets/otrf-mordor/*/*.json; do
  [ -f "$f" ] || continue
  rel=${f#"$ROOT"/data/datasets/}
  EVENT_FILES="${EVENT_FILES:+$EVENT_FILES,}/data/$rel"
done
[ -n "$EVENT_FILES" ] || { echo "no Mordor telemetry under data/datasets/otrf-mordor: run scripts/datasets/datasets.py fetch --only otrf-mordor" >&2; exit 2; }
: "${MGR_EMAIL:?set MGR_EMAIL to a soc_manager user (scan account, or a realm user with AUTH=oidc)}" "${L2_EMAIL:?set L2_EMAIL to a responder_l2 or analyst user of the same tenant}"
EPS=${EPS:-500}; BATCH=${BATCH:-25}; STEADY_S=${STEADY_S:-300}; BURST_S=${BURST_S:-60}; RECOVER_S=${RECOVER_S:-180}
STEPS=${STEPS:-100,200,300,400,500,600}; STEP_S=${STEP_S:-60}
echo "k6 $MODE against $BASE (eps=$EPS batch=$BATCH steps=$STEPS)"
set +e
$D run --rm --network "${P}_edge" --user 0 \
  -v "$(w "$ROOT/scripts/loadtest"):/scripts:ro" -v "$(w "$ROOT/deploy/prod/certs/caddy-root.crt"):/ca/root.crt:ro" \
  -v "$(w "$PW_FILE"):/secrets/loadtest_password:ro" -v "$(w "$OUT"):/out" \
  -v "$(w "$ROOT/scripts/datasets"):/replay:ro" -v "$(w "$ROOT/data/datasets"):/data:ro" \
  -e EVENT_FILES="$EVENT_FILES" -e MGR_EMAIL="$MGR_EMAIL" -e L2_EMAIL="$L2_EMAIL" -e MGR2_EMAIL="${MGR2_EMAIL:-}" -e AUTH="$AUTH" \
  -e SSL_CERT_FILE=/ca/root.crt -e BASE_URL="$BASE" -e MODE="$MODE" -e EPS="$EPS" -e BATCH="$BATCH" -e STEADY_S="$STEADY_S" \
  -e BURST_S="$BURST_S" -e RECOVER_S="$RECOVER_S" -e READ_RPS="${READ_RPS:-40}" -e KICKOFF_RPS="${KICKOFF_RPS:-1}" \
  -e HUNT_RPS="${HUNT_RPS:-0.5}" -e REPORT_PER_MIN="${REPORT_PER_MIN:-2}" -e STEPS="$STEPS" -e STEP_S="$STEP_S" -e TENANTS="${TENANTS:-2}" -e LAG_PER_MIN="${LAG_PER_MIN:-12}" \
  "$K6_IMAGE" run --quiet --out "csv=/out/$MODE.csv" --summary-export "/out/$MODE.summary.json" /scripts/triagepilot.js > "$OUT/$MODE.txt" 2>&1
rc=$?
set -e
# k6 puts setup()'s return value (the session tokens) into the summary export: never keep it on disk
$PY -c "import json,sys; p=sys.argv[1]; d=json.load(open(p)); d.pop('setup_data', None); json.dump(d, open(p, 'w'))" "$(w "$OUT/$MODE.summary.json")" 2>/dev/null || true
tail -60 "$OUT/$MODE.txt"
$PY "$(w "$ROOT/scripts/loadtest/analyze.py")" "$(w "$OUT/$MODE.csv")" --mode "$MODE" --steady "$STEADY_S" --burst "$BURST_S" --recover "$RECOVER_S" \
  --batch "$BATCH" --eps "$EPS" --steps "$STEPS" --step-s "$STEP_S" --json "$(w "$OUT/$MODE.analysis.json")" --gate > "$OUT/$MODE.md"
gate=$?
cat "$OUT/$MODE.md"
echo "k6 exit code: $rc (non-zero = a k6 threshold was crossed); analysis exit code: $gate"
exit $gate
