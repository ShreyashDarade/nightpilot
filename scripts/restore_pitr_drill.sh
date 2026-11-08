#!/bin/sh
# Point-in-time recovery drill (WAL-G base backup + continuous WAL archive in S3). Measures the RPO and RTO honestly:
#
#  1. a fresh WAL-G base backup, and the archiver's state
#  2. a heartbeat writer commits one row per second into tp_ops.pitr_heartbeat on the running source
#  3. CRASH: the source postgres is SIGKILLed mid-write (no clean shutdown, no final WAL switch)
#  4. restore A ("latest") into a FRESH container from S3 only, while the source is still down (so nothing archived after the
#     crash can help) -> RPO = last row committed on the source - last row recovered; RTO = fetch + replay + promote + check
#  5. the source is restarted (crash recovery from its own WAL) to learn exactly what had been committed before the crash
#  6. restore B: point-in-time to a timestamp T in the middle of the heartbeat -> every row <= T present, none after T
#  7. cleanup: drill containers removed, heartbeat schema dropped on the source
#
#   sh scripts/restore_pitr_drill.sh            (prod stack running; DOCKER / TP_COMPOSE_PROJECT as for the other scripts)
set -eu
D=${DOCKER:-docker}
P=${TP_COMPOSE_PROJECT:-tp-prod}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
command -v cygpath >/dev/null 2>&1 && ROOT=$(cygpath -m "$ROOT")
SECRETS="$ROOT/deploy/prod/secrets"
export MSYS_NO_PATHCONV=1
dc() { $D compose -p "$P" -f "$ROOT/deploy/prod/docker-compose.yml" "$@"; }   # quoted: the repo path may contain spaces
HEARTBEAT_S=${TP_PITR_HEARTBEAT_S:-150}
KILL_AT_S=${TP_PITR_KILL_AT_S:-140}
PYB=$(command -v python3 || command -v python)
now() { "$PYB" -c 'import time; print(f"{time.time():.3f}")'; }
src() { dc exec -T postgres psql -X -qAt -U triagepilot -d triagepilot "$@"; }
id=$$
cleanup() {
  $D rm -fv "tp-pitr-a-$id" "tp-pitr-b-$id" >/dev/null 2>&1 || true
  [ -n "${crashed:-}" ] && dc start postgres >/dev/null 2>&1 || true   # never leave the source down
}
trap cleanup EXIT INT TERM

# disk guard: a restore writes the whole database again (plus WAL) into a container: refuse to start without room for it above a floor (TP_PITR_MIN_FREE_GB, default 8, measured on the docker data root)
FREE_GB=$($D run --rm -v /:/host:ro --entrypoint df "tp-prod-postgres:${TP_IMAGE_TAG:-local}" -BG /host/var/lib/docker 2>/dev/null | awk 'NR==2{gsub("G","",$4); print $4}' || true)
DB_GB=$(src -c "select ceil(pg_database_size('triagepilot')/1024.0/1024/1024)" | tr -d '')
echo "== 0. disk: ${FREE_GB:-unknown} GB free in the docker data root, database ${DB_GB} GB (one restore needs about that much plus WAL); floor ${TP_PITR_MIN_FREE_GB:-8} GB"
if [ -n "${FREE_GB:-}" ] && [ "$FREE_GB" -lt $((DB_GB + ${TP_PITR_MIN_FREE_GB:-8})) ]; then echo "REFUSING: not enough room (need > database + floor). Free space or lower TP_PITR_MIN_FREE_GB knowingly." >&2; exit 3; fi
echo "== 1. base backup + archiver"
if [ "${TP_PITR_SKIP_FRESH_BACKUP:-0}" = 1 ]; then echo "   TP_PITR_SKIP_FRESH_BACKUP=1: using the latest existing base backup (RPO and RTO are measured the same way)"; else
dc exec -T walg-basebackup /usr/local/bin/walg-basebackup.sh once 2>&1 | tail -1; fi
dc exec -T walg-basebackup /usr/local/bin/walg.sh backup-list 2>/dev/null | tail -2
src -c "select 'archiver: archived='||archived_count||' failed='||failed_count||' last='||coalesce(last_archived_wal,'-') from pg_stat_archiver"
src -c "show archive_timeout" | sed 's/^/archive_timeout=/'

echo "== 2. heartbeat writer ($HEARTBEAT_S rows, one committed per second)"
src -c "create schema if not exists tp_ops; drop table if exists tp_ops.pitr_heartbeat; create table tp_ops.pitr_heartbeat (n bigint primary key, ts timestamptz not null default clock_timestamp())"
dc exec -d -T postgres psql -X -q -U triagepilot -d triagepilot -c "DO \$\$ BEGIN FOR i IN 1..$HEARTBEAT_S LOOP INSERT INTO tp_ops.pitr_heartbeat(n) VALUES (i); COMMIT; PERFORM pg_sleep(1); END LOOP; END \$\$;"
t_start=$(now)
"$PYB" -c "import time; time.sleep(60)"
T=$(src -c "select to_char((select ts from tp_ops.pitr_heartbeat where n=(select max(n) from tp_ops.pitr_heartbeat)-2) + interval '500 milliseconds', 'YYYY-MM-DD HH24:MI:SS.MS+00')" | tr -d '\r')
echo "   PITR target T = $T"
"$PYB" -c "import time; time.sleep(max(0, $KILL_AT_S - 60 - ($(now) - $t_start - 60)))"

echo "== 3. crash: SIGKILL the source postgres"
$D kill -s KILL "${P}-postgres-1" >/dev/null
crashed=1
t_crash=$(now)
echo "   killed at $("$PYB" -c "import datetime; print(datetime.datetime.utcfromtimestamp($t_crash).isoformat(timespec='milliseconds'))")Z"

restore() {  # restore NAME [recovery_target_time]
  # hot-standby-critical settings (max_connections, ...) must be >= the primary's or recovery aborts: match the compose command
  name=$1; target=${2:-}
  extra=""
  [ -n "$target" ] && extra="echo \"recovery_target_time = '$target'\" >> \$PGDATA/postgresql.auto.conf; echo \"recovery_target_action = 'promote'\" >> \$PGDATA/postgresql.auto.conf;"
  # the object store of the WAL archive: the same TP_WALG_S3_* settings as the stack (export the values of deploy/prod/.env first when they are not the lab defaults; unset = walg.sh's defaults)
  WALG_ENV=""
  for v in TP_WALG_S3_ENDPOINT TP_WALG_S3_PREFIX TP_WALG_S3_ACCESS_KEY TP_WALG_S3_REGION; do eval "val=\${$v:-}"; [ -n "$val" ] && WALG_ENV="$WALG_ENV -e $v=$val"; done
  # shellcheck disable=SC2086
  $D run -d --name "$name" --network "${P}_backend" --user postgres --label tp.drill=1 $WALG_ENV \
    -v "$SECRETS/minio_backup_secret_key:/run/secrets/minio_backup_secret_key:ro" -v "$SECRETS/walg_libsodium_key:/run/secrets/walg_libsodium_key:ro" \
    --entrypoint /bin/sh "tp-prod-postgres:${TP_IMAGE_TAG:-local}" -c "set -e; export PGDATA=/var/lib/postgresql/data;
      /usr/local/bin/walg.sh backup-fetch \$PGDATA LATEST;
      touch \$PGDATA/recovery.signal;
      echo \"restore_command = '/usr/local/bin/walg.sh wal-fetch %f %p'\" >> \$PGDATA/postgresql.auto.conf; $extra
      exec postgres -D \$PGDATA -c archive_mode=off -c listen_addresses='' -c max_connections=${TP_PG_MAX_CONNECTIONS:-200}" >/dev/null
  for _ in $(seq 1 600); do
    r=$($D exec "$name" psql -X -qAt -U triagepilot -d triagepilot -c "select pg_is_in_recovery()" 2>/dev/null | tr -d '\r' || true)
    [ "$r" = f ] && return 0
    [ "$($D inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ] || { echo "   restore container exited:"; $D logs "$name" 2>&1 | tail -15; return 1; }
    "$PYB" -c "import time; time.sleep(0.5)"
  done
  return 1
}
q() { $D exec "$1" psql -X -qAt -U triagepilot -d triagepilot -c "$2" | tr -d '\r'; }

echo "== 4. restore A: latest state from S3 only (source still down)"
t0=$(now)
restore "tp-pitr-a-$id"
a_n=$(q "tp-pitr-a-$id" "select coalesce(max(n),0) from tp_ops.pitr_heartbeat")
a_ts=$(q "tp-pitr-a-$id" "select extract(epoch from max(ts)) from tp_ops.pitr_heartbeat")
a_tables=$(q "tp-pitr-a-$id" "select count(*) from pg_tables where schemaname='public'")
rto_a=$("$PYB" -c "print(f'{$(now) - $t0:.1f}')")
echo "   recovered heartbeat rows: $a_n (public tables: $a_tables), RTO_seconds=$rto_a"

# restore A's numbers are read: its container (a full copy of the database) is removed now, so restore B does not need a second copy on disk
$D rm -fv "tp-pitr-a-$id" >/dev/null 2>&1 || true
echo "== 5. restart the source; what had it committed before the crash?"
dc start postgres >/dev/null 2>&1
for _ in $(seq 1 120); do src -c "select 1" >/dev/null 2>&1 && break; "$PYB" -c "import time; time.sleep(1)"; done
s_n=$(src -c "select max(n) from tp_ops.pitr_heartbeat" | tr -d '\r')
s_ts=$(src -c "select extract(epoch from max(ts)) from tp_ops.pitr_heartbeat" | tr -d '\r')
rpo=$("$PYB" -c "print(f'{max(0.0, float(\"$s_ts\") - float(\"${a_ts:-0}\" or 0)):.1f}')")
echo "   source committed rows before crash: $s_n; lost in restore A: $((s_n - a_n)) rows; RPO_seconds=$rpo"

echo "== 6. restore B: point in time T = $T"
t0=$(now)
restore "tp-pitr-b-$id" "$T"
b_max=$(q "tp-pitr-b-$id" "select to_char(max(ts) at time zone 'UTC','YYYY-MM-DD HH24:MI:SS.MS') from tp_ops.pitr_heartbeat")
b_after=$(q "tp-pitr-b-$id" "select count(*) from tp_ops.pitr_heartbeat where ts > '$T'::timestamptz")
b_gap=$(q "tp-pitr-b-$id" "select round(extract(epoch from ('$T'::timestamptz - max(ts)))::numeric, 3) from tp_ops.pitr_heartbeat")
rto_b=$("$PYB" -c "print(f'{$(now) - $t0:.1f}')")
echo "   restored up to $b_max UTC; rows after T: $b_after; T - last restored row: ${b_gap}s; RTO_seconds=$rto_b"

echo "== 7. cleanup"
src -c "drop schema tp_ops cascade" >/dev/null
ok=1
[ "$b_after" = 0 ] || ok=0
"$PYB" -c "import sys; sys.exit(0 if 0 <= float('$b_gap') < 1.6 else 1)" || ok=0
"$PYB" -c "import sys; sys.exit(0 if float('$rpo') <= 15*60 else 1)" || ok=0
echo "PITR RPO_seconds=$rpo (target <= 900) RTO_latest_seconds=$rto_a RTO_pitr_seconds=$rto_b pitr_exact=$([ "$b_after" = 0 ] && echo yes || echo NO)"
[ $ok = 1 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
