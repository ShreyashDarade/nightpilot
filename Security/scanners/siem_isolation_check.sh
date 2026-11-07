#!/bin/sh
# Repeatable proof that the SIEM services are network-isolated (run inside the WSL docker distro, stack up with the siem/heavy profile):
#   sh Security/scanners/siem_isolation_check.sh
# Networks: `siem` (wazuh-indexer, wazuh-manager, elasticsearch, their setup jobs, the API) and `siem_agent` (wazuh-manager and the lab agent only).
# Every check prints PASS or FAIL; the exit code is the number of failed checks. A check that EXPECTS a refusal proves it by a real connection attempt
# from a container that sits on the network under test, not by reading the compose file.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(d=$HERE; while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
PROBE="$HERE/siem_isolation_probe.py"
PY=${PY_IMG:-public.ecr.aws/docker/library/python:3.11.18-slim-trixie}
P=tp-prod
fails=0
check() {  # check "<label>" "<expected substring>" "<output>"
  if printf '%s' "$3" | grep -q -- "$2"; then echo "PASS  $1"; else echo "FAIL  $1: expected '$2', got: $(printf '%s' "$3" | tr '\n' ' ' | cut -c1-200)"; fails=$((fails + 1)); fi
}
on() { docker run --rm --network "$1" -v "$PROBE:/p.py:ro" "$PY" python -I /p.py "$2" "$3" "$4" "$5" 2>&1; }   # on <network> <target>...
echo "== from a container on the BACKEND network (every other service lives there): the SIEM hosts must be unreachable"
o=$(docker run --rm --network ${P}_backend -v "$PROBE:/p.py:ro" "$PY" python -I /p.py tcp:wazuh-indexer:9200 tcp:wazuh-manager:55000 tcp:wazuh-manager:1514 tcp:wazuh-manager:1515 tcp:elasticsearch:9200 tcp:wazuh-agent:1514)
for t in wazuh-indexer:9200 wazuh-manager:55000 wazuh-manager:1514 wazuh-manager:1515 elasticsearch:9200 wazuh-agent:1514; do check "backend -> $t refused" "tcp:$t -> closed" "$o"; done
echo "== from a container on the SIEM network (what the connectors and tooling see)"
o=$(docker run --rm --network ${P}_siem -v "$PROBE:/p.py:ro" "$PY" python -I /p.py http:elasticsearch:9200:/ tcp:wazuh-indexer:9200 tcp:wazuh-manager:55000 tcp:postgres:5432 tcp:redis:6379 tcp:wazuh-manager:1514)
check "siem -> elasticsearch answers 401 without credentials (authentication is ON)" "http:elasticsearch:9200:/ -> HTTP 401" "$o"
check "siem -> wazuh-indexer reachable" "tcp:wazuh-indexer:9200 -> open" "$o"
check "siem -> wazuh-manager API reachable" "tcp:wazuh-manager:55000 -> open" "$o"
check "siem -> postgres refused" "tcp:postgres:5432 -> closed" "$o"
check "siem -> redis refused" "tcp:redis:6379 -> closed" "$o"
# NOTE (known residual, not asserted): wazuh-manager is a member of BOTH networks, so its agent ports (1514/1515) are reachable from `siem` and its API port (55000)
# from `siem_agent`. Enrollment needs the authd password and the API needs credentials (default logins are refused); the network split removes the agent from backend and the
# backend from the SIEM, it does not put a firewall between the two manager networks.
echo "== from the lab AGENT container (a monitored host: the thing an attacker compromises)"
o=$(docker exec -i ${P}-wazuh-agent-1 python3 - tcp:wazuh-manager:1514 tcp:wazuh-manager:1515 tcp:postgres:5432 tcp:redis:6379 tcp:api:8000 tcp:wazuh-indexer:9200 tcp:wazuh-manager:55000 tcp:elasticsearch:9200 tcp:minio:9000 < "$PROBE" 2>&1)
check "agent -> wazuh-manager 1514 open (events)" "tcp:wazuh-manager:1514 -> open" "$o"
check "agent -> wazuh-manager 1515 open (enrollment)" "tcp:wazuh-manager:1515 -> open" "$o"
for t in postgres:5432 redis:6379 api:8000 wazuh-indexer:9200 elasticsearch:9200 minio:9000; do check "agent -> $t refused" "tcp:$t -> closed" "$o"; done
echo "== from the API container (the only product client of the SIEM)"
o=$(docker exec -i ${P}-api-1 python - tcp:wazuh-indexer:9200 tcp:wazuh-manager:55000 tcp:elasticsearch:9200 < "$PROBE" 2>&1)
for t in wazuh-indexer:9200 wazuh-manager:55000 elasticsearch:9200; do check "api -> $t open" "tcp:$t -> open" "$o"; done
echo "== the agent is still connected to the manager"
o=$(docker exec ${P}-wazuh-manager-1 /var/ossec/bin/agent_control -l 2>&1)
check "agent 001 Active" "tp-lab-agent, IP: any, Active" "$o"
echo "siem isolation check: $fails failed"
exit $fails
