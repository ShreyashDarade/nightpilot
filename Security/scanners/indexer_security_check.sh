#!/bin/sh
# Repeatable proof of the Wazuh indexer's security plugin (run inside the WSL docker distro, stack up with docker-compose.indexer-security.yml):
#   sh Security/scanners/indexer_security_check.sh
# Env: TP_PROJECT (compose project, default tp-prod), TP_WAZUH_OUT (directory holding indexer-ca.pem, default deploy/prod/out/wazuh), PY_IMG.
# A throwaway container on the project's `siem` network makes real HTTPS requests; the exit code is the number of failed checks.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(d=$HERE; while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
P=${TP_PROJECT:-tp-prod}
OUT=${TP_WAZUH_OUT:-$ROOT/deploy/prod/out/wazuh}
PY=${PY_IMG:-public.ecr.aws/docker/library/python:3.11.18-slim-trixie}
[ -s "$OUT/indexer-ca.pem" ] || { echo "no $OUT/indexer-ca.pem: is the indexer-security overlay applied?" >&2; exit 2; }
docker run --rm --network "${P}_siem" -v "$HERE/indexer_security_check.py:/c.py:ro" -v "$OUT/indexer-ca.pem:/ca.pem:ro" -v "$ROOT/deploy/prod/secrets:/s:ro" \
  "$PY" python -I /c.py wazuh-indexer /ca.pem /s
