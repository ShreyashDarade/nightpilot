#!/bin/bash
# Lab only. The Linux release-gate run (scripts/gate/run_gate.py --host linux) on a `git archive` of one commit, in a throwaway container, with node for the console steps and a throwaway
# PostgreSQL migrated to head for tests/pg_rls. Run it inside the WSL docker distro, when no load test or other heavy work runs (it is long: the backend, ai and contract suites in order).
#
#   bash deploy/scan/gate_rehearsal.sh [<commit>]            # default: HEAD of the working tree's repository (the committed content only; uncommitted files are NOT in the run)
#   GATE_ONLY=lint,migrations bash deploy/scan/gate_rehearsal.sh   # a subset (the runner's --only)
#   GATE_OVERLAY="Backend/migrations/versions/0053_x.py" ...   # working-tree files copied over the snapshot before the gate runs (logged)
#   GATE_CMD='uv run --no-sync pytest -o addopts= -p no:cacheprovider tests/contract/test_x.py -v' bash deploy/scan/gate_rehearsal.sh <commit>   # run THIS shell command in the gate container (snapshot, python
#      environment, migrated throwaway PostgreSQL; $AP / $OW = the app / owner role passwords, tp-gate-pg = the database host) instead of run_gate.py, for example a contract test on PostgreSQL
#
# Nothing of the live stack is touched: its own containers, network and volumes are not used. It creates and removes: container tp-gate-pg, network tpgate-net, the snapshot directory /var/tmp/tp-gate-<commit>
# (kept until the next run so the logs can be read; a few hundred MB with node_modules and the python environment; the next run replaces it). Output: <repo>/deploy/prod/out/gate/gate_<UTC>.json (+ per-step logs).
# tests/ (git-ignored) and, if the commit lacks it, scripts/gate/run_gate.py are copied from the working tree into the snapshot: say so when you quote the verdict.
# CPU/memory: 3 CPUs, 4 GB. Real capture blobs are read from <repo>/data (mounted read-only) because `git archive` does not carry them.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
COMMIT=${1:-$(git -C "$R" rev-parse --short HEAD)}
D=/var/tmp/tp-gate-$COMMIT
OUT="$R/deploy/prod/out/gate"; mkdir -p "$OUT"
PY=public.ecr.aws/docker/library/python:3.11.18-slim-trixie
# the throwaway database uses the image the stack's own postgres runs on (the tag of the running container), never a hard-coded old tag; override with GATE_PG_IMAGE or TP_IMAGE_TAG
RUNNING_TAG=$(docker inspect tp-prod-postgres-1 --format '{{.Config.Image}}' 2>/dev/null | sed 's/.*://')
PGIMG=${GATE_PG_IMAGE:-tp-prod-postgres:${TP_IMAGE_TAG:-${RUNNING_TAG:-local}}}
NODE_VERSION=22.17.0
LOG="$OUT/rehearsal_${COMMIT}.log"
say() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$LOG"; }
: > "$LOG"
say "gate rehearsal on commit $COMMIT (repo $R); free space: $(df -h /var/lib/docker | tail -1 | awk '{print $4}') in the docker store"
rm -rf "$D"; mkdir -p "$D"; (cd "$R" && git archive "$COMMIT") | tar -x -C "$D" || { say "git archive failed"; exit 2; }
# tests/ is git-ignored (a decision of the project owner), so the archive has no test suites: they come from the WORKING TREE. The same goes for scripts/gate/run_gate.py if the commit does not have it yet.
if [ ! -d "$D/tests" ]; then cp -r "$R/tests" "$D/tests" || { say "could not copy tests/ from the working tree"; exit 2; }; say "tests/ taken from the working tree (git-ignored): $(find "$D/tests" -type f -name '*.py' | wc -l) python files; the verdict covers THESE tests, not a committed copy"; fi
if [ ! -f "$D/scripts/gate/run_gate.py" ]; then mkdir -p "$D/scripts/gate" && cp "$R/scripts/gate/run_gate.py" "$D/scripts/gate/run_gate.py" && say "scripts/gate/run_gate.py taken from the working tree (not in the commit)"; fi
if [ -d "$R/docs/spec" ] && [ ! -d "$D/docs/spec" ]; then mkdir -p "$D/docs" && cp -r "$R/docs/spec" "$D/docs/spec" && say "local-only spec copied: docs/spec ($(find "$D/docs/spec" -type f | wc -l) files; docs/ is git-ignored, like tests/; the tests that read it are verified against THIS copy)"; fi
for d in backend ai contract pg_rls traceability; do [ -d "$D/tests/$d" ] || say "WARNING: tests/$d is missing: that step would run nothing"; done
# GATE_OVERLAY="path/a path/b": files copied from the WORKING TREE over the snapshot (for example a migration that is not committed yet), each one logged. Paths relative to the repository root, no spaces.
for f in ${GATE_OVERLAY:-}; do mkdir -p "$D/$(dirname "$f")" && cp "$R/$f" "$D/$f" && say "overlay: $f taken from the working tree (not in the commit)" || { say "overlay failed for $f"; exit 2; }; done
say "snapshot: $(find "$D" -type f | wc -l) files in $D"
# 1. throwaway PostgreSQL (data on tmpfs: nothing reaches the disk), roles from the stack's own init script
PWD_DIR="$D/.pg"; mkdir -p "$PWD_DIR"
od -An -tx1 -N24 /dev/urandom | tr -d ' \n' > "$PWD_DIR/owner_password"; od -An -tx1 -N24 /dev/urandom | tr -d ' \n' > "$PWD_DIR/app_password"; chmod 644 "$PWD_DIR"/*_password
cleanup() { docker rm -f tp-gate-pg tp-gate-run >/dev/null 2>&1; docker network rm tpgate-net >/dev/null 2>&1; }
cleanup; trap cleanup EXIT
docker network create tpgate-net >/dev/null || exit 2
docker run -d --name tp-gate-pg --network tpgate-net --label tp.throwaway=1 \
  -e POSTGRES_USER=triagepilot -e POSTGRES_DB=triagepilot -e POSTGRES_PASSWORD_FILE=/run/pw/owner_password -e TP_APP_DB_PASSWORD_FILE=/run/pw/app_password -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  -v "$PWD_DIR:/run/pw:ro" -v "$D/deploy/prod/postgres/01-app-role.sh:/docker-entrypoint-initdb.d/01-app-role.sh:ro" \
  --tmpfs /var/lib/postgresql/data:uid=999,gid=999,size=1500m --shm-size 256m --memory 1536m --cpus 1 "$PGIMG" \
  postgres -c max_connections=100 -c password_encryption=scram-sha-256 >/dev/null || { say "could not start the throwaway PostgreSQL ($PGIMG)"; exit 2; }
for i in $(seq 1 60); do docker exec tp-gate-pg psql -qAt -U triagepilot -d triagepilot -c "select 1 from pg_roles where rolname='triagepilot_app'" 2>/dev/null | grep -q 1 && break; sleep 1; done
say "throwaway PostgreSQL ready: $(docker exec tp-gate-pg psql -qAt -U triagepilot -d triagepilot -c 'show server_version' 2>&1)"
# 2. the gate, in one container: python 3.11 + uv + node (official tarball, checksum verified) ; the snapshot is writable (node_modules, the python environment), the real captures read-only
ONLY=${GATE_ONLY:+--only $GATE_ONLY}
# The OTRF atomic pool is read from a copy on the VM's own filesystem when there is one: Windows Defender deletes members of it on the Windows side (deploy/scan/vm_extract_atomic.py builds the copy,
# idempotent, verified against MANIFEST.json); only that pool is overlaid, MANIFEST.json and every other pool still come from the Windows folder.
POOL_MOUNT=""
if [ -d /root/tp-gate-data/otrf-mordor-atomic ]; then POOL_MOUNT="-v /root/tp-gate-data/otrf-mordor-atomic:/work/data/datasets/otrf-mordor-atomic:ro"; say "atomic pool: the VM copy /root/tp-gate-data/otrf-mordor-atomic is mounted over the Windows one"; fi
# The EVTX-ATTACK-SAMPLES pools (evtx-attack-all: the .evtx files, evtx-attack-all-json: their conversions) are re-verified file by file for EVERY fixture by the import-pack test; on the Windows drive through 9p one pass costs 1.7 s,
# so the test stalls for over 20 minutes. Their VM-disk copies (cp -a, then diff -rq against the Windows copy) are mounted over the Windows ones, like the atomic pool; the files are byte-identical.
for d in evtx-attack-all evtx-attack-all-json; do
  if [ -d "/root/tp-gate-data/$d" ]; then
    if diff -rq "$R/data/datasets/$d" "/root/tp-gate-data/$d" > /dev/null 2>&1; then
      POOL_MOUNT="$POOL_MOUNT -v /root/tp-gate-data/$d:/work/data/datasets/$d:ro"; say "dataset $d: the VM copy /root/tp-gate-data/$d (byte-identical to the Windows copy, checked now with diff -rq) is mounted over the Windows one"
    else
      say "dataset $d: the VM copy differs from the Windows copy: NOT mounted"
    fi
  fi
done
docker run --rm --name tp-gate-run --network tpgate-net --memory 4g --cpus 3 \
  -v "$D:/work" -v "$R/data:/work/data:ro" $POOL_MOUNT \
  -e UV_PROJECT_ENVIRONMENT=/work/.venv -e UV_CACHE_DIR=/work/.uvcache -e UV_LINK_MODE=copy -e PYTHONDONTWRITEBYTECODE=1 -e TP_BLOB_DIR=/tmp/blobs -e TMPDIR=/tmp -e CI=1 -e GATE_NODE_VERSION=$NODE_VERSION -e GATE_CMD \
  --tmpfs /tmp:size=1g,exec "$PY" sh -c '
set -u
pip install -q --no-cache-dir uv==0.13.6 2>&1 | tail -1
cd /work
echo "== node $GATE_NODE_VERSION (official tarball, sha256 checked)"
python - <<PYEOF
import hashlib, os, tarfile, urllib.request
v = os.environ["GATE_NODE_VERSION"]
base = f"https://nodejs.org/dist/v{v}/"
name = f"node-v{v}-linux-x64.tar.xz"
sums = dict(l.split("  ", 1)[::-1] for l in urllib.request.urlopen(base + "SHASUMS256.txt", timeout=60).read().decode().splitlines() if "  " in l)
data = urllib.request.urlopen(base + name, timeout=300).read()
assert hashlib.sha256(data).hexdigest() == sums[name], "node tarball checksum mismatch"
open("/tmp/node.tar.xz", "wb").write(data)
tarfile.open("/tmp/node.tar.xz").extractall("/opt")
os.rename(f"/opt/node-v{v}-linux-x64", "/opt/node")
print("node checksum ok")
PYEOF
export PATH=/opt/node/bin:$PATH; node --version; npm --version
uv sync --frozen --all-packages 2>&1 | tail -1
echo "== uv cache warm-up: python-evtx==0.8.1 (the evtx-all tests run it with uv --offline)"; uv run --no-sync --with python-evtx==0.8.1 python -c "import Evtx" 2>&1 | tail -2; echo "warm-up exit: $?"
OW=$(cat /work/.pg/owner_password); AP=$(cat /work/.pg/app_password)
echo "== alembic upgrade head on the throwaway PostgreSQL (owner role)"
TP_ENV=test TP_MIGRATION_DATABASE_URL="postgresql+psycopg://triagepilot:$OW@tp-gate-pg:5432/triagepilot" uv run --no-sync alembic upgrade head 2>&1 | tail -2
echo "alembic current: $(TP_ENV=test TP_MIGRATION_DATABASE_URL="postgresql+psycopg://triagepilot:$OW@tp-gate-pg:5432/triagepilot" uv run --no-sync alembic current 2>&1 | tail -1)"
[ -n "${GATE_CMD:-}" ] || { echo "== console dependencies (npm ci)"; (cd Frontend && npm ci --no-audit --no-fund 2>&1 | tail -2); }
export TP_PG_RLS_URL="postgresql+psycopg://triagepilot_app:$AP@tp-gate-pg:5432/triagepilot"
export OW AP
if [ -n "${GATE_CMD:-}" ]; then
echo "== GATE_CMD (instead of run_gate.py): $GATE_CMD"
sh -c "$GATE_CMD" > /tmp/gate_cmd.out 2>&1; rc=$?
tail -150 /tmp/gate_cmd.out
echo "gate cmd exit $rc"
else
echo "== run_gate.py --host linux"
uv run --no-sync python scripts/gate/run_gate.py --host linux --out /work/out '"$ONLY"' 2>&1 | tail -60
echo "gate exit: $?"
fi
' 2>&1 | tee -a "$LOG"
say "container finished"
# 3. the verdict and the logs out of the snapshot, into the repository's git-ignored out directory
if [ -d "$D/out" ]; then cp -r "$D/out/." "$OUT/" && say "verdict and step logs copied to $OUT: $(ls "$D/out" | grep -c json) json, $(ls "$D/out" | grep -c log) logs"; fi
J=$(ls -t "$OUT"/gate_*.json 2>/dev/null | head -1)
[ -n "$J" ] && say "verdict file: $J"
say "done; snapshot kept at $D (replaced by the next run)"
