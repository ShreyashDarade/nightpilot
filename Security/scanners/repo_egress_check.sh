#!/bin/sh
# Proof of the repository-scan egress path: the six source hosts reach their real sites THROUGH the egress gateway and nothing else does.
# Run inside the WSL docker distro. The exit code is the number of failed checks.
#   sh Security/scanners/repo_egress_check.sh --throwaway   # a throwaway gateway built from the working tree's render.py/template on its own networks (the live stack is untouched)
#   sh Security/scanners/repo_egress_check.sh               # the live stack (needs the compose with the scan_egress network applied)
# Env: EGRESS_IMG (default tp-prod-egress:$TP_IMAGE_TAG), PY_IMG, REPO_RATE_URL (a real public archive larger than 40 MB for the rate check), REPO_RATE_CAP_MBS (default 5).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(d=$HERE; while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
PROBE="$HERE/repo_egress_probe.py"
PY=${PY_IMG:-public.ecr.aws/docker/library/python:3.11.18-slim-trixie}
TAG=${TP_IMAGE_TAG:-r3-751bc06}
EGRESS_IMG=${EGRESS_IMG:-tp-prod-egress:$TAG}
RATE_URL=${REPO_RATE_URL:-https://codeload.github.com/python/cpython/tar.gz/refs/tags/v3.12.7}
RATE_CAP=${REPO_RATE_CAP_MBS:-5}
HOSTS="github.com codeload.github.com gitlab.com registry.npmjs.org pypi.org files.pythonhosted.org"
fails=0
say() { printf '%s\n' "$*"; }
run() {  # run <network> <probe args...>  -> prints the probe's line, counts failures
  net=$1; shift
  out=$(docker run --rm --network "$net" -v "$PROBE:/p.py:ro" "$PY" python -I /p.py "$@" 2>&1)
  say "$out" | tail -1
  case "$out" in PASS*) ;; *) fails=$((fails + 1)) ;; esac
}
cleanup() { docker rm -f tpgw-gateway >/dev/null 2>&1; docker network rm tpgw-int tpgw-ext >/dev/null 2>&1; }
if [ "${1:-}" = "--throwaway" ]; then
  trap cleanup EXIT
  cleanup
  docker network create --internal tpgw-int >/dev/null && docker network create tpgw-ext >/dev/null || exit 2
  alias_args=""; for h in $HOSTS; do alias_args="$alias_args --network-alias $h"; done
  E="$ROOT/deploy/docker/egress"
  # shellcheck disable=SC2086
  docker create --name tpgw-gateway --network tpgw-int $alias_args --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add CHOWN \
    -v "$E/render.py:/templates/render.py:ro" -v "$E/nginx.conf.template:/templates/nginx.conf.template:ro" "$EGRESS_IMG" >/dev/null || exit 2
  docker network connect tpgw-ext tpgw-gateway && docker start tpgw-gateway >/dev/null || exit 2
  sleep 4
  say "== throwaway gateway ($EGRESS_IMG + this working tree's render.py/template) on tpgw-int (internal) + tpgw-ext (internet)"
  NET=tpgw-int; GW=tpgw-gateway; NOT_ALLOWED_NET=tpgw-int
else
  say "== the live stack: the api container, the investigation worker and the egress gateway"
  NET=""; GW=egress-gateway
fi
check_in_container() {  # check_in_container <container> <probe args...>   (live mode)
  c=$1; shift
  if docker exec "$c" python -c "pass" >/dev/null 2>&1; then
    out=$(docker exec -i "$c" python - "$@" < "$PROBE" 2>&1)
    say "$out" | tail -1
    case "$out" in PASS*) ;; *) fails=$((fails + 1)) ;; esac
  else
    say "FAIL  no python in container $c"; fails=$((fails + 1))
  fi
}
if [ -n "$NET" ]; then
  for h in $HOSTS; do run "$NET" resolves "$h"; done
  for h in github.com pypi.org; do run "$NET" allowed "$h"; done
  run "$NET" not-resolves example.org
  run "$NET" denied-sni "$GW" example.org
  run "$NET" denied-sni "$GW" raw.githubusercontent.com
  say "== rate cap (real download through the gateway)"
  run "$NET" rate "$RATE_URL" "$RATE_CAP"
else
  for h in $HOSTS; do check_in_container tp-prod-api-1 resolves "$h"; done
  for h in github.com pypi.org; do check_in_container tp-prod-api-1 allowed "$h"; done
  # NOT checked here: that example.org does not resolve. The API is on the `public` network by design (webhooks, SMTP, SIEM); what keeps repository scans to the six hosts is the API's own allow-list,
  # proven by `detectors_live.py repo-scan` (a URL on a host outside the list is refused with 4xx before any connection).
  check_in_container tp-prod-api-1 denied-sni "$GW" example.org
  check_in_container tp-prod-api-1 denied-sni "$GW" raw.githubusercontent.com
  say "== the investigation worker must NOT reach the repository hosts"
  for h in github.com pypi.org; do check_in_container tp-prod-investigation-worker-1 not-resolves "$h"; done
  say "== rate cap (real download through the gateway)"
  check_in_container tp-prod-api-1 rate "$RATE_URL" "$RATE_CAP"
fi
say "repo egress check: $fails failed"
exit "$fails"
