#!/bin/bash
# Lab only. Verifies the running tp-prod stack against a saved baseline BEFORE any traffic goes in: per-tenant row counts, alembic head, the container set, health, intake lag, the edge, the collector
# and the isolation checks. Run it inside the WSL docker distro.
#
#   bash deploy/scan/verify_stack.sh --save  deploy/prod/out/baseline-<name>.txt      # write the counts file (before a risky step: a recreate, a compaction, a PITR drill)
#   bash deploy/scan/verify_stack.sh --compare deploy/prod/out/baseline-<name>.txt    # after the step: counts must be identical (a growing tenant is shown as a difference, not hidden)
#   bash deploy/scan/verify_stack.sh                                                  # checks only (no counts file)
#   CHECKS=0 bash deploy/scan/verify_stack.sh --compare FILE                          # skip the isolation checks (siem, indexer, socket proxy), which take a minute
#
# Needs TP_IMAGE_TAG for the isolation checks that build images' names (default: the tag of the running API container). Exit status: 0 only if every check passed.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
MODE=${1:-}; FILE=${2:-}
OUTD="$R/deploy/prod/out/security"; mkdir -p "$OUTD"
fails=0
say() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
bad() { say "FAIL: $*"; fails=$((fails + 1)); }
ok() { say "ok:   $*"; }
lag() { docker exec tp-prod-redpanda-1 rpk group describe triagepilot-intake 2>/dev/null | awk '$1 ~ /triagepilot.intake/ && $3 ~ /^[0-9]+$/ {l+=$6} END {print l+0}'; }
counts() { docker exec -i tp-prod-postgres-1 sh -c 'PGPASSWORD=$(cat /run/secrets/postgres_owner_password) psql -h 127.0.0.1 -U triagepilot -d triagepilot -tA' <<SQL
select 'raw ' || tenant_id || '=' || count(*) from raw_events group by tenant_id order by 1;
select 'normalized ' || tenant_id || '=' || count(*) from normalized_events group by tenant_id order by 1;
select 'alerts ' || tenant_id || '=' || count(*) from alerts group by tenant_id order by 1;
select 'alembic ' || version_num from alembic_version;
SQL
}
TAG=${TP_IMAGE_TAG:-$(docker inspect tp-prod-api-1 --format '{{.Config.Image}}' 2>/dev/null | sed 's/.*://')}
say "== verify_stack: image tag $TAG; $(docker ps -q | wc -l) containers running"

# 1. containers
n_bad=$(docker ps --format '{{.Names}} {{.Status}}' | grep -cE 'unhealthy|Restarting|starting')
[ "$n_bad" = 0 ] && ok "no container unhealthy, starting or restarting" || bad "$n_bad container(s) unhealthy/starting: $(docker ps --format '{{.Names}} {{.Status}}' | grep -E 'unhealthy|Restarting|starting' | tr '\n' ';')"
n_exit=$(docker ps -a --filter status=exited --format '{{.Names}} {{.Status}}' | grep -vc '(0)')
[ "$n_exit" = 0 ] && ok "no one-shot exited non-zero" || bad "exited non-zero: $(docker ps -a --filter status=exited --format '{{.Names}} {{.Status}}' | grep -v '(0)' | tr '\n' ';')"
docker ps --format '{{.Names}}' | sort > "$OUTD/verify-containers.txt"; say "container set written to $OUTD/verify-containers.txt ($(wc -l < "$OUTD/verify-containers.txt") names)"

# 2. database counts and the schema head
cnow=$(counts) || { bad "could not read the per-tenant counts"; cnow=""; }
case "$MODE" in
  --save) [ -n "$FILE" ] || { echo "usage: --save FILE" >&2; exit 2; }; mkdir -p "$(dirname "$FILE")"; printf '%s\n' "$cnow" > "$FILE"; ok "counts saved to $FILE ($(printf '%s\n' "$cnow" | wc -l) lines)";;
  --compare) [ -f "$FILE" ] || { echo "no such baseline: $FILE" >&2; exit 2; }
     if [ "$cnow" = "$(cat "$FILE")" ]; then ok "per-tenant counts and alembic head identical to $FILE"; else bad "counts differ from $FILE:"; diff "$FILE" <(printf '%s\n' "$cnow") | sed 's/^/        /'; fi;;
esac
say "alembic: $(printf '%s\n' "$cnow" | grep '^alembic')"

# 3. lag, edge, readiness, collector
l=$(lag); [ "$l" = 0 ] && ok "intake lag 0" || bad "intake lag $l"
e=$(curl -sk -m 15 -o /dev/null -w '%{http_code}' --resolve triagepilot.localhost:8443:127.0.0.1 https://triagepilot.localhost:8443/readyz); [ "$e" = 200 ] && ok "edge /readyz 200" || bad "edge /readyz $e"
a=$(docker exec tp-prod-api-1 python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=5).status)" 2>&1 | tail -1); [ "$a" = 200 ] && ok "api readyz 200" || bad "api readyz $a"
c=$(docker exec tp-prod-agent-collector-1 python -c "import urllib.request,json; d=json.load(urllib.request.urlopen('http://127.0.0.1:8099/status',timeout=5)); print(d['shipper']['state'], d['heartbeat']['last_error'])" 2>&1 | tail -1)
case "$c" in "ok None"|"idle None") ok "collector shipper $c";; *) bad "collector status: $c";; esac
if [ "$(docker inspect tp-prod-api-1 --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -c '^TP_LOCAL_LOGIN=1')" = 1 ]; then ok "api has the scan settings (local login on)"; else bad "api TP_LOCAL_LOGIN is not 1 (the scan stack's settings are missing: recreate through stack.sh, never a bare compose up)"; fi

# 4. isolation checks (about a minute)
if [ "${CHECKS:-1}" = 1 ]; then
  cd "$R" || exit 2
  export TP_IMAGE_TAG=$TAG TP_INDEXER_SECURITY=1
  for chk in siem_isolation_check indexer_security_check socket_proxy_check; do
    if sh Security/scanners/$chk.sh > "$OUTD/verify-$chk.log" 2>&1; then ok "$chk: $(tail -1 "$OUTD/verify-$chk.log")"; else bad "$chk: $(tail -1 "$OUTD/verify-$chk.log") (log $OUTD/verify-$chk.log)"; fi
  done
fi
[ "$fails" = 0 ] && { say "RESULT: PASS"; exit 0; }
say "RESULT: FAIL ($fails check(s))"; exit 1
