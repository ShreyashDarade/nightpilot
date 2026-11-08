#!/bin/bash
# Lab only. The PITR drill with a watchdog and post-drill checks, inside the WSL docker distro (scripts/restore_pitr_drill.sh does the drill itself).
#
#   bash deploy/scan/pitr_run.sh            # TP_IMAGE_TAG defaults to the tag of the running API container
#
# It SIGKILLs the LIVE Postgres about 140 s into a heartbeat writer, so the database is down for the restore A time (3.5 minutes on 2026-11-08). Announce it to every lane first.
# Pre-checks (abort otherwise): C: free >= 19 GB, Windows free RAM readable. Watchdog every 10 s: C: free < 8 GB or Windows free RAM < 1 GB -> removes the drill containers (label tp.drill=1),
# starts Postgres, kills the drill. Afterwards: per-tenant counts before vs after, readiness, lag, collector, C: free. Output: deploy/prod/out/pitr_<date>/. Never wsl --shutdown.
R=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$R/deploy/prod/out/pitr_$(date -u +%F)"; mkdir -p "$OUT"
L="$OUT/orchestration.log"; : > "$L"
say() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$L"; }
PS=/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe
cfree() { df -BM /mnt/c | tail -1 | awk '{gsub("M","",$4); print $4}'; }
ramkb() { $PS -NoProfile -NonInteractive -Command "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory" 2>/dev/null | tr -d '\r\n '; }
lag() { docker exec tp-prod-redpanda-1 rpk group describe triagepilot-intake 2>/dev/null | awk '$1 ~ /triagepilot.intake/ && $3 ~ /^[0-9]+$/ {l+=$6} END {print l+0}'; }
counts() { docker exec -i tp-prod-postgres-1 sh -c 'PGPASSWORD=$(cat /run/secrets/postgres_owner_password) psql -h 127.0.0.1 -U triagepilot -d triagepilot -tA' <<SQL
select 'raw ' || tenant_id || '=' || count(*) from raw_events group by tenant_id order by 1;
select 'normalized ' || tenant_id || '=' || count(*) from normalized_events group by tenant_id order by 1;
select 'alerts ' || tenant_id || '=' || count(*) from alerts group by tenant_id order by 1;
select 'alembic ' || version_num from alembic_version;
SQL
}
C0=$(cfree); R0=$(ramkb)
say "== pre: C: free ${C0} MB; Windows free RAM ${R0:-?} KB; lag $(lag); VM load $(cut -d' ' -f1 /proc/loadavg); unhealthy: $(docker ps --format '{{.Names}} {{.Status}}' | grep -cE 'unhealthy|Restarting')"
[ -n "$R0" ] || { say "Windows RAM unreadable: abort"; exit 2; }
[ "$C0" -ge 19456 ] || { say "C: free ${C0} MB < 19 GB bar: abort"; exit 2; }
say "== counts before"; counts | tee -a "$L" > "$OUT/counts-before.txt"
say "== backups available"; docker exec tp-prod-walg-basebackup-1 /usr/local/bin/walg.sh backup-list 2>&1 | tail -3 | tee -a "$L"

# watchdog: C: floor (8 GB) or Windows RAM floor (1 GB) -> remove the drill containers and make sure Postgres is up, then stop the drill
( while :; do
    sleep 10
    [ -f "$OUT/.finished" ] && break
    cf=$(cfree); rk=$(ramkb); why=""
    [ -n "$cf" ] && [ "$cf" -lt 8192 ] && why="C: free ${cf} MB < 8 GB"
    [ -n "$rk" ] && [ "$rk" -lt 1048576 ] 2>/dev/null && why="Windows free RAM ${rk} KB < 1 GB"
    echo "$(date -u +%H:%M:%SZ) watch: c_free_mb=$cf win_free_ram_kb=${rk:-?}" >> "$L"
    if [ -n "$why" ]; then
      echo "$(date -u +%H:%M:%SZ) STOP: $why -> removing drill containers, starting postgres, killing the drill" >> "$L"
      pkill -f restore_pitr_drill.sh; docker ps -aq --filter label=tp.drill=1 | xargs -r docker rm -fv >/dev/null 2>&1
      docker start tp-prod-postgres-1 >/dev/null 2>&1; break
    fi
  done ) &
WD=$!

say "== drill: TP_PITR_SKIP_FRESH_BACKUP=1 (scripts/restore_pitr_drill.sh)"
cd "$R" || exit 2
TP_IMAGE_TAG="${TP_IMAGE_TAG:-$(docker inspect tp-prod-api-1 --format '{{.Config.Image}}' | sed 's/.*://')}" TP_PITR_SKIP_FRESH_BACKUP=1 sh scripts/restore_pitr_drill.sh > "$OUT/drill.log" 2>&1
rc=$?
touch "$OUT/.finished"; wait $WD 2>/dev/null
say "drill exit=$rc"; cat "$OUT/drill.log" | tee -a "$L" | tail -40
say "== after: make sure the source is up"
for i in $(seq 1 60); do docker exec tp-prod-postgres-1 psql -X -qAt -U triagepilot -d triagepilot -c "select 1" >/dev/null 2>&1 && break; sleep 3; done
say "postgres: $(docker inspect tp-prod-postgres-1 --format '{{.State.Status}} {{.State.Health.Status}}')"
say "drill containers left: $(docker ps -aq --filter label=tp.drill=1 | wc -l)"
for i in $(seq 1 40); do n=$(docker ps --format '{{.Names}} {{.Status}}' | grep -cE 'unhealthy|starting|Restarting'); [ "$n" -eq 0 ] && break; sleep 5; done
say "unhealthy/starting after waiting: $(docker ps --format '{{.Names}} {{.Status}}' | grep -E 'unhealthy|starting|Restarting' | tr '\n' ';')"
say "== counts after"; counts | tee -a "$L" > "$OUT/counts-after.txt"
say "counts differences (before vs after):"; diff "$OUT/counts-before.txt" "$OUT/counts-after.txt" | tee -a "$L" || true
say "api ready: $(docker exec tp-prod-api-1 python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=5).status)" 2>&1 | tail -1); edge: $(curl -sk -m 10 -o /dev/null -w '%{http_code}' --resolve triagepilot.localhost:8443:127.0.0.1 https://triagepilot.localhost:8443/readyz)"
for i in $(seq 1 30); do l=$(lag); [ "$l" -le 0 ] && break; sleep 10; done
say "lag after: $(lag)"
say "collector: $(docker exec tp-prod-agent-collector-1 python -c "import urllib.request,json; d=json.load(urllib.request.urlopen('http://127.0.0.1:8099/status',timeout=3)); print(d['shipper']['state'], d['heartbeat'])" 2>&1 | tail -1 | cut -c1-160)"
say "C: free after: $(cfree) MB (before ${C0})"
say "done"
