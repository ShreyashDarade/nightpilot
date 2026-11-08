#!/bin/sh
# Lane T: bring the prod-shaped Docker stack up/down/status inside the WSL distro "aura-docker" (Docker 29, classic builder).
#
#   sh deploy/scan/stack.sh build            # build the images this file's stack needs (api/worker/web already built are reused)
#   sh deploy/scan/stack.sh up [profiles]    # core stack + optional profiles, e.g.  up idp siem streaming llm scan
#   sh deploy/scan/stack.sh status           # container state, health and memory
#   sh deploy/scan/stack.sh down             # stop + remove THIS project's containers (volumes are KEPT; never pruned)
#
# Everything goes through the project name `tp-prod`, so only containers/networks/volumes this stack created are touched.
# The scan override (docker-compose.scan.yml) is always layered on: it changes nothing unless the `scan` profile is asked for,
# except the api env (see that file). Set TP_SCAN_OVERRIDE=0 to run the stack exactly as shipped.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(d=$(cd "$(dirname "$0")" && pwd); while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
export TP_IMAGE_TAG=${TP_IMAGE_TAG:-r3-8c92564}   # the images are built from `git archive <commit>`; set TP_IMAGE_TAG when you build another tag
export COMPOSE_PROJECT_NAME=tp-prod
export TP_WEB_TAG=${TP_WEB_TAG:-$TP_IMAGE_TAG}   # the console image may be newer than the rest: set TP_WEB_TAG to its tag
export TP_SCAN_DIR=$HERE TP_ROOT=$ROOT
OUTDIR="$ROOT/deploy/prod/out/security"; mkdir -p "$OUTDIR"
# one random password per machine for the scan accounts (never printed, never committed: out/ is git-ignored)
if [ ! -s "$OUTDIR/.scan-password" ]; then
  (umask 077; head -c 256 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 40 > "$OUTDIR/.scan-password")
  chmod 644 "$OUTDIR/.scan-password"   # read by the non-root app user through a Docker secret bind mount
fi
cd "$ROOT/deploy/prod"
F="-f docker-compose.yml"
# TP_EXTRA_COMPOSE=/absolute/path.yml (NO spaces in the path: F is a plain word list; copy the file to /var/tmp first): one more override file (for example deploy/scan/docker-compose.old-image.yml when the images are older than the compose file). Use the same value for every stack.sh command of that stack. It is layered DIRECTLY after docker-compose.yml, BEFORE the scan overlay: placed last, the scan overlay re-adds what it should remove (checked with `compose config`).
[ -n "${TP_EXTRA_COMPOSE:-}" ] && F="$F -f $TP_EXTRA_COMPOSE"
[ "${TP_SCAN_OVERRIDE:-1}" = 1 ] && F="$F -f ../scan/docker-compose.scan.yml"
# TP_INDEXER_SECURITY=1: the Wazuh indexer with its security plugin (HTTPS, accounts, roles; deploy/prod/docker-compose.indexer-security.yml). Use it for EVERY stack.sh command of that stack (up, down, status).
[ "${TP_INDEXER_SECURITY:-0}" = 1 ] && F="$F -f docker-compose.indexer-security.yml"
cmd=${1:-status}; [ $# -gt 0 ] && shift

# one tiny generate after any Ollama start: the model load (about 76 s on CPU) happens here, not in the first real run; kept loaded for 30 min (OLLAMA_KEEP_ALIVE)
llm_warm() {
  M=${TP_OLLAMA_MODEL:-qwen2.5:3b}; t0=$(date +%s)
  if docker exec tp-prod-ollama-1 ollama run "$M" "Reply with the single word: ready" --keepalive 30m >/dev/null 2>&1; then echo "ollama warm: $M loaded in $(( $(date +%s) - t0 )) s"; else echo "ollama warm: FAILED for $M (is it pulled? stack.sh llm-pull)" >&2; fi
}

profiles() { p=""; for x in "$@"; do p="$p --profile $x"; done; echo "$p"; }

case "$cmd" in
  build)
    # images are tagged $TP_IMAGE_TAG (default r3-8c92564 = `git archive 8c92564`); this builds the ones named (default: egress postgres pdf backup)
    for svc in ${*:-egress-gateway postgres pdf-renderer backup}; do
      echo "== build $svc"; docker compose $F build "$svc"
    done ;;
  up)
    # llm profile (LAB ONLY): TP_SCAN_RUN_DEADLINE_S=900 gives a 3B model on CPU time for a planning plus a synthesis call; the shipped default stays 90 s
    for x in "$@"; do case "$x" in scan) export TP_SCAN_LOCAL_LOGIN=1 TP_SCAN_RATE_LIMITS=${TP_SCAN_RATE_LIMITS:-'{"auth":{"ip":[100000,60]},"search":{"ip":[1000000,60],"tenant":[1000000,60],"user":[1000000,60]},"ingest":{"ip":[1000000,60],"tenant":[1000000,60]},"export":{"ip":[100000,60],"tenant":[100000,60],"user":[100000,60]}}'} TP_SCAN_EXPOSE_OPENAPI=true ;; llm) export TP_MODEL_PROVIDER=ollama TP_OLLAMA_URL=http://ollama:11434 TP_SCAN_RUN_DEADLINE_S=${TP_SCAN_RUN_DEADLINE_S:-900} ;; esac; done
    # shellcheck disable=SC2046
    # TP_UP_ARGS: extra arguments for `up` (for example "--force-recreate api intake-worker"); the scan settings above are exported either way
    docker compose $F $(profiles "$@") up -d --no-build ${TP_UP_ARGS:-}
    # wait until every long-running container with a healthcheck is healthy (one-shots such as migrate/scan-seed just have to exit 0)
    end=$(( $(date +%s) + ${WAIT:-900} ))
    while :; do
      bad=$(docker ps --filter label=com.docker.compose.project=tp-prod --format '{{.Names}} {{.Status}}' | grep -E "unhealthy|starting" || true)
      fail=$(docker ps -a --filter label=com.docker.compose.project=tp-prod --filter status=exited --format '{{.Names}} {{.Status}}' | grep -v "(0)" || true)
      [ -z "$bad" ] && [ -z "$fail" ] && break
      [ -n "$fail" ] && { echo "FAILED one-shot(s):"; echo "$fail"; exit 1; }
      [ "$(date +%s)" -gt "$end" ] && { echo "TIMEOUT waiting for:"; echo "$bad"; exit 1; }
      sleep 5
    done
    echo "stack healthy"
    for x in "$@"; do if [ "$x" = llm ]; then llm_warm; fi; done ;;   # an `&&` list returned 1 when `llm` was not the last profile (up heavy scan llm proof agent) although the stack was healthy
  llm-warm) llm_warm ;;
  llm-pull)
    # the only step that needs the internet: fetch the model into the named volume tp-prod_ollama_data (volume created by compose)
    MODEL=${1:-${TP_OLLAMA_MODEL:-qwen2.5:3b}}
    docker volume inspect tp-prod_ollama_data >/dev/null 2>&1 || docker volume create --label com.docker.compose.project=tp-prod --label com.docker.compose.volume=ollama_data tp-prod_ollama_data >/dev/null
    docker run --rm -v tp-prod_ollama_data:/root/.ollama --entrypoint sh "ollama/ollama:${TP_OLLAMA_TAG:-0.12.6}" -c "ollama serve >/tmp/o.log 2>&1 & for i in \$(seq 1 30); do ollama list >/dev/null 2>&1 && break; sleep 1; done; ollama pull $MODEL && ollama list" ;;
  replay)
    # feed the fetched real datasets (data/datasets) into the stack's Wazuh indexer from a throwaway container on the SIEM network (the indexer is no longer on backend)
    docker run --rm --network tp-prod_siem -v "$ROOT/data:/data:ro" -v "$ROOT/scripts/datasets:/r:ro"       public.ecr.aws/docker/library/python:3.11.18-slim-trixie python -I /r/replay.py --data /data/datasets --indexer http://wazuh-indexer:9200 "$@" ;;
  status)
    docker compose $F --profile heavy --profile idp --profile siem --profile streaming --profile llm ps -a --format 'table {{.Name}}\t{{.State}}\t{{.Health}}'
    echo; docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}' $(docker compose $F --profile heavy --profile llm ps -q) 2>/dev/null || true ;;
  down)
    docker compose $F --profile heavy --profile idp --profile siem --profile streaming --profile llm --profile scan down --remove-orphans ;;
  *) echo "usage: stack.sh build|up|replay|llm-warm|llm-pull|status|down" >&2; exit 2 ;;
esac
