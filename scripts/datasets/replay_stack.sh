#!/bin/sh
# Run replay.py against the lab stack from the WSL docker distro (python3 + docker CLI there). One wrapper for every lane.
#
#   sh scripts/datasets/replay_stack.sh inject   --only msf_record_mic [--compound] [--limit N] [--eps 200] [--run-id R] [--resume-from N] [--dry-run]
#   sh scripts/datasets/replay_stack.sh readback --run-id R        counts per dataset: alerts out, with mitre, levels, top rules
#   sh scripts/datasets/replay_stack.sh export   --run-id R        every alert of the run, verbatim, to data/replay/R.alerts.jsonl (+ .alerts.manifest.json)
#   sh scripts/datasets/replay_stack.sh direct   [--per-set 400]   the DIRECT mode (alerts written straight into the indexer; a loader, not a detector)
#
# inject changes manager state (it raises alerts through the manager's analysis queue with `docker exec`): run it only in a stack window. readback, export and direct
# use a throwaway container on the stack's network (the indexer is not published) and read or write nothing but data/replay and the indexer.
#
# Environment (all optional):
#   TP_REPLAY_NETWORK        docker network the indexer is reachable on                      (default tp-prod_siem)
#   TP_INDEXER_URL           the indexer's URL as seen from that network                     (default http://wazuh-indexer:9200)
#   TP_INDEXER_USER          the indexer user (security plugin on)         \  both are needed together; the password is read from the file and
#   TP_INDEXER_PASSWORD_FILE host path of a file holding its password      /  never printed or put on a command line (the file is mounted read-only)
#   TP_INDEXER_CA            host path of the CA that signed the indexer's certificate (use with an https:// TP_INDEXER_URL)
[ -n "${BASH_VERSION:-}" ] || exec bash "$0" "$@"
set -euo pipefail
ROOT=$(d=$(cd "$(dirname "$0")" && pwd); while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
PY_IMG=${PY_IMG:-public.ecr.aws/docker/library/python:3.11.18-slim-trixie}
NET=${TP_REPLAY_NETWORK:-tp-prod_siem}
IDX=${TP_INDEXER_URL:-http://wazuh-indexer:9200}
MODE=${1:?usage: replay_stack.sh inject|readback|export|direct [replay.py args]}
shift
mounts=() ; idx_args=(--indexer "$IDX")
if [ -n "${TP_INDEXER_USER:-}" ]; then
  [ -f "${TP_INDEXER_PASSWORD_FILE:-}" ] || { echo "TP_INDEXER_USER needs TP_INDEXER_PASSWORD_FILE (a file)" >&2; exit 2; }
  mounts+=(-v "$TP_INDEXER_PASSWORD_FILE:/idx_pw:ro"); idx_args+=(--indexer-user "$TP_INDEXER_USER" --indexer-password-file /idx_pw)
fi
if [ -n "${TP_INDEXER_CA:-}" ]; then
  [ -f "$TP_INDEXER_CA" ] || { echo "TP_INDEXER_CA is not a file" >&2; exit 2; }
  mounts+=(-v "$TP_INDEXER_CA:/idx_ca.pem:ro"); idx_args+=(--indexer-ca-file /idx_ca.pem)
fi
case "$MODE" in
  inject)
    exec python3 "$ROOT/scripts/datasets/replay.py" --data "$ROOT/data/datasets" --run-dir "$ROOT/data/replay" --through-wazuh inject "$@" ;;
  readback|export)
    mkdir -p "$ROOT/data/replay"
    exec docker run --rm --network "$NET" -v "$ROOT/data/replay:/run" -v "$ROOT/scripts/datasets:/r:ro" "${mounts[@]}" "$PY_IMG" \
      python -I /r/replay.py --through-wazuh "$MODE" --run-dir /run "${idx_args[@]}" "$@" ;;
  direct)
    exec docker run --rm --network "$NET" -v "$ROOT/data/datasets:/data/datasets:ro" -v "$ROOT/scripts/datasets:/r:ro" "${mounts[@]}" "$PY_IMG" \
      python -I /r/replay.py --data /data/datasets "${idx_args[@]}" "$@" ;;
  *) echo "unknown mode '$MODE' (inject, readback, export, direct)" >&2; exit 2 ;;
esac
