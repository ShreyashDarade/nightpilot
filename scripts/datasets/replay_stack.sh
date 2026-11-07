#!/bin/sh
# Run replay.py against the lab stack from the WSL docker distro (python3 + docker CLI there). One wrapper for every lane.
#
#   sh scripts/datasets/replay_stack.sh inject   --only msf_record_mic [--compound] [--limit N] [--eps 200] [--run-id R] [--resume-from N] [--dry-run]
#   sh scripts/datasets/replay_stack.sh readback --run-id R        counts per dataset: alerts out, with mitre, levels, top rules
#   sh scripts/datasets/replay_stack.sh export   --run-id R        every alert of the run, verbatim, to data/replay/R.alerts.jsonl (+ .alerts.manifest.json)
#   sh scripts/datasets/replay_stack.sh direct   [--per-set 400]   the DIRECT mode (alerts written straight into the indexer; a loader, not a detector)
#
# inject changes manager state (it raises alerts through the manager's analysis queue with `docker exec`): run it only in a stack window. readback, export and direct
# use a throwaway container on the stack's backend network (the indexer is not published) and read or write nothing but data/replay and the indexer.
set -eu
ROOT=$(d=$(cd "$(dirname "$0")" && pwd); while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
PY_IMG=${PY_IMG:-public.ecr.aws/docker/library/python:3.11.18-slim-trixie}
MODE=${1:?usage: replay_stack.sh inject|readback|export|direct [replay.py args]}
shift
case "$MODE" in
  inject)
    exec python3 "$ROOT/scripts/datasets/replay.py" --data "$ROOT/data/datasets" --run-dir "$ROOT/data/replay" --through-wazuh inject "$@" ;;
  readback|export)
    mkdir -p "$ROOT/data/replay"
    exec docker run --rm --network tp-prod_backend -v "$ROOT/data/replay:/run" -v "$ROOT/scripts/datasets:/r:ro" "$PY_IMG" \
      python -I /r/replay.py --through-wazuh "$MODE" --run-dir /run --indexer http://wazuh-indexer:9200 "$@" ;;
  direct)
    exec docker run --rm --network tp-prod_backend -v "$ROOT/data/datasets:/data/datasets:ro" -v "$ROOT/scripts/datasets:/r:ro" "$PY_IMG" \
      python -I /r/replay.py --data /data/datasets --indexer http://wazuh-indexer:9200 "$@" ;;
  *) echo "unknown mode '$MODE' (inject, readback, export, direct)" >&2; exit 2 ;;
esac
