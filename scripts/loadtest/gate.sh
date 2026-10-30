#!/bin/sh
# Release gate 5 in one command: boot the prod stack with the load-test overlay (seeded data, audited break-glass login),
# wait until it is healthy, run the mixed steady-state + 2x burst + recovery test over TLS, and print PASS/FAIL against the
# SLOs (spec 14.1, docs/contracts/api.md). Exit code 0 = gate passed.
#
#   sh scripts/loadtest/gate.sh                       # EPS=500 (spec target)
#   EPS=200 STEADY_S=600 sh scripts/loadtest/gate.sh   # scaled to a smaller machine (state the scale in the report)
#   KEEP_UP=1 sh scripts/loadtest/gate.sh              # leave the stack running afterwards
#   BUILD=0 sh scripts/loadtest/gate.sh                # reuse the images already built (no rebuild)
#   RESET=0 sh scripts/loadtest/gate.sh                # keep the previous run's volumes (default: start from empty volumes)
#   API_REPLICAS=4 TP_API_CPUS=1.5 INTAKE_WORKERS=2 TP_INTAKE_CONSUMERS=1 sh scripts/loadtest/gate.sh   # size to the machine
#   (API capacity scales with replicas: keep TP_API_WORKERS=1, since each worker process has its own /metrics registry)
# Windows/Git Bash: DOCKER="env -u DOCKER_HOST docker --context desktop-linux" sh scripts/loadtest/gate.sh
set -eu
D=${DOCKER:-docker}
P=${TP_COMPOSE_PROJECT:-tp-prod}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
command -v cygpath >/dev/null 2>&1 && ROOT=$(cygpath -m "$ROOT")
export MSYS_NO_PATHCONV=1
dc() { $D compose -p "$P" -f "$ROOT/deploy/prod/docker-compose.yml" -f "$ROOT/deploy/prod/docker-compose.loadtest.yml" "$@"; }
[ -s "$ROOT/deploy/prod/secrets/jwt_secret" ] || sh "$ROOT/deploy/prod/init-secrets.sh"
if [ "${BUILD:-1}" = 1 ]; then
  echo "== build our images"
  dc build
fi
if [ "${RESET:-1}" = 1 ]; then
  # a gate measures a fresh stack: earlier runs leave a Kafka backlog and correlated history in the volumes
  echo "== reset: remove the ${P} load-test volumes (RESET=0 keeps them)"
  dc down -v --remove-orphans
fi
echo "== boot (seed; the first seed takes a few minutes)"
dc up -d --wait --wait-timeout 900 --scale intake-worker="${INTAKE_WORKERS:-1}" --scale api="${API_REPLICAS:-1}"
echo "== load test: EPS=${EPS:-500} BATCH=${BATCH:-25} steady=${STEADY_S:-300}s burst=${BURST_S:-60}s recovery=${RECOVER_S:-600}s"
set +e
DOCKER="$D" TP_COMPOSE_PROJECT="$P" EPS="${EPS:-500}" BATCH="${BATCH:-25}" STEADY_S="${STEADY_S:-300}" BURST_S="${BURST_S:-60}" \
  RECOVER_S="${RECOVER_S:-600}" sh "$ROOT/scripts/loadtest/run.sh" steady
rc=$?
set -e
[ "${KEEP_UP:-0}" = 1 ] || dc down
echo "release gate 5: $([ $rc = 0 ] && echo PASS || echo FAIL) (details: deploy/prod/out/steady.md)"
exit $rc
