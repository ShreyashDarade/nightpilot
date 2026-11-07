#!/bin/sh
# Proof that the Docker socket proxy in front of the agent collector forwards GET /events and NOTHING else.
# Run inside the WSL docker distro. The exit code is the number of failed checks.
#   sh Security/scanners/socket_proxy_check.sh --throwaway   # a throwaway proxy (the image and the section flags of deploy/prod/docker-compose.yml) on its own internal network
#   sh Security/scanners/socket_proxy_check.sh               # the live stack: probes docker-socket-proxy FROM the agent-collector container (python is in the API image)
# The throwaway mode takes the image reference and every section flag from `docker compose config`, so it proves what the compose file actually declares.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(d=$HERE; while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
PY=${PY_IMG:-public.ecr.aws/docker/library/python:3.11.18-slim-trixie}
compose() { docker compose -p tp-prod -f "$ROOT/deploy/prod/docker-compose.yml" --profile agent "$@"; }
PROBE=$(mktemp)
trap 'rm -f "$PROBE"; docker rm -f tpsp-proxy >/dev/null 2>&1; docker network rm tpsp-net >/dev/null 2>&1' EXIT
cat > "$PROBE" <<'PYEOF'
import http.client
import sys

HOST = sys.argv[1]
fails = 0


def call(method, path):
    c = http.client.HTTPConnection(HOST, 2375, timeout=5)
    try:
        c.request(method, path)
        r = c.getresponse()
        r.read(64)
        return r.status
    except Exception as e:  # noqa: BLE001
        return type(e).__name__
    finally:
        c.close()


def expect(label, got, want):
    global fails
    ok = got == want
    print(("PASS " if ok else "FAIL ") + label + " -> " + str(got))
    fails += 0 if ok else 1


expect("GET /events (the one allowed call)", call("GET", "/events?since=0&until=1"), 200)
for p in ["/containers/json", "/containers/abc/json", "/containers/abc/logs", "/info", "/version", "/images/json", "/networks", "/volumes", "/exec/abc/json", "/_ping", "/system/df", "/secrets", "/swarm"]:
    expect("GET " + p, call("GET", p), 403)
for m, p in [("POST", "/containers/create"), ("POST", "/containers/abc/exec"), ("POST", "/containers/abc/start"), ("DELETE", "/containers/abc"), ("POST", "/events"), ("POST", "/build")]:
    expect(m + " " + p, call(m, p), 403)
print("socket proxy: %d failed" % fails)
sys.exit(fails)
PYEOF
if [ "${1:-}" = "--throwaway" ]; then
  # the image reference and the environment of the service, exactly as compose resolves them
  CFG=$(mktemp)
  compose config --format json > "$CFG" || { echo "docker compose config failed" >&2; rm -f "$CFG"; exit 2; }
  IMG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["services"]["docker-socket-proxy"]["image"])' "$CFG") || { rm -f "$CFG"; exit 2; }
  ENVS=$(python3 -c 'import json,sys; [print("-e %s=%s" % kv) for kv in sorted(json.load(open(sys.argv[1]))["services"]["docker-socket-proxy"]["environment"].items())]' "$CFG") || { rm -f "$CFG"; exit 2; }
  rm -f "$CFG"
  echo "== throwaway proxy: $IMG"
  docker rm -f tpsp-proxy >/dev/null 2>&1; docker network rm tpsp-net >/dev/null 2>&1
  docker network create --internal tpsp-net >/dev/null || exit 2
  # shellcheck disable=SC2086
  docker run -d --name tpsp-proxy --network tpsp-net --cap-drop ALL --security-opt no-new-privileges:true -v /var/run/docker.sock:/var/run/docker.sock:ro $ENVS "$IMG" >/dev/null || exit 2
  sleep 3
  docker run --rm --network tpsp-net -v "$PROBE:/p.py:ro" "$PY" python -I /p.py tpsp-proxy
  exit $?
fi
echo "== the live stack: docker-socket-proxy probed from the agent-collector container"
docker exec -i tp-prod-agent-collector-1 python - docker-socket-proxy < "$PROBE"
