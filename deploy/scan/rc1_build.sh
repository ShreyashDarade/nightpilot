#!/bin/bash
# Lab only. Builds ALL 8 images of the stack from `git archive <commit>` (never the working tree), one at a time, with Trivy and the security register gate per image, and prints one summary table.
# Run it inside the WSL docker distro. Tuesday's rc1 build is this one command.
#
#   bash deploy/scan/rc1_build.sh <commit>                     # tag r3-<commit> for all 8 images
#   TAG=rc1 bash deploy/scan/rc1_build.sh <commit>             # a different tag
#   ONLY="api investigation-worker" bash deploy/scan/rc1_build.sh <commit>    # a subset (compose service names)
#
# Order: api, investigation-worker, caddy (web), egress-gateway, postgres, backup, pdf-renderer, wazuh-agent.
# Per image: `docker compose build <service>` from the snapshot (base images are the digest-pinned references in the compose files), Trivy HIGH/CRITICAL on the image, then
# Security/exceptions/build_register.py --verify for that image against Security/exceptions/register.json. The wazuh-agent image is the LAB test agent (not part of the product): it is scanned for the evidence
# folder and reported, but it is NOT gated (decision of 2026-11-08).
# Stops at the first BUILD failure. A gate failure does not stop the run (every image is reported), but the final exit status is 1 if any gated image has open findings.
# Guards: refuses to start with less than MIN_FREE_GB (default 12) free on C: (measured through /mnt/c), and checks again before every build. Nothing is pruned or removed except the snapshot directory
# /var/tmp/tp-src-<commit> that it creates itself. The scanner scripts and the register come from the WORKING TREE of this repository (OPS-owned, committed); the images come from the commit.
# Output: deploy/prod/out/security/rc1-build-<commit>.{log,json,md}; per-image Trivy reports trivy-<image>_<tag>.json in the same folder.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
COMMIT=${1:?usage: rc1_build.sh <commit>}
FULL=$(git -C "$R" rev-parse --verify --quiet "$COMMIT^{commit}") || { echo "unknown commit $COMMIT" >&2; exit 2; }
SHORT=$(git -C "$R" rev-parse --short "$FULL")
TAG=${TAG:-r3-$SHORT}
MIN_FREE_GB=${MIN_FREE_GB:-12}
OUTD="$R/deploy/prod/out/security"; mkdir -p "$OUTD"
LOG="$OUTD/rc1-build-$SHORT.log"; JSON="$OUTD/rc1-build-$SHORT.json"; MD="$OUTD/rc1-build-$SHORT.md"
D=/var/tmp/tp-src-$SHORT
say() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$LOG"; }
cfree_gb() { df -BG /mnt/c 2>/dev/null | tail -1 | awk '{gsub("G","",$4); print $4}'; }
: > "$LOG"
say "rc1 build: commit $SHORT ($(git -C "$R" log -1 --format=%s "$FULL" | cut -c1-90)); tag $TAG; C: free $(cfree_gb) GB (floor $MIN_FREE_GB)"
[ "$(cfree_gb)" -ge "$MIN_FREE_GB" ] || { say "REFUSING: C: free below $MIN_FREE_GB GB"; exit 3; }
rm -rf "$D"; mkdir -p "$D"; (cd "$R" && git archive "$FULL") | tar -x -C "$D" || { say "git archive failed"; exit 2; }
say "snapshot: $(find "$D" -type f | wc -l) files in $D (the working tree's uncommitted files are NOT in it)"
# the API image records what it was built from (GET /v1/admin/platform-status: "built_without_it" when these are empty): the full commit and the build time, ISO 8601 UTC
export TP_BUILD_COMMIT=$FULL TP_BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
export TP_IMAGE_TAG=$TAG TP_EGRESS_TAG=$TAG COMPOSE_PROJECT_NAME=tp-prod
say "build arguments: TP_BUILD_COMMIT=$TP_BUILD_COMMIT TP_BUILD_TIME=$TP_BUILD_TIME"
# service  image-name  gated(1/0)
PLAN="api:tp-prod-api:1 investigation-worker:tp-prod-worker:1 caddy:tp-prod-web:1 egress-gateway:tp-prod-egress:1 postgres:tp-prod-postgres:1 backup:tp-prod-backup:1 pdf-renderer:tp-prod-pdf:1 wazuh-agent:tp-prod-wazuh-agent:0"
rows=""; gate_fail=0; build_fail=0
addrow() { local r; r=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s' "$@"); rows="$rows$r"$'\n'; }   # one tab-separated row per image
for entry in $PLAN; do
  svc=${entry%%:*}; rest=${entry#*:}; img=${rest%:*}; gated=${rest##*:}
  if [ -n "${ONLY:-}" ] && ! echo " $ONLY " | grep -q " $svc "; then continue; fi
  say "== $svc -> $img:$TAG  (C: free $(cfree_gb) GB)"
  [ "$(cfree_gb)" -ge "$MIN_FREE_GB" ] || { say "STOP: C: free below $MIN_FREE_GB GB before building $svc"; build_fail=1; addrow "$svc" "$img" - - - - "NOT BUILT (disk floor)"; break; }
  t0=$(date +%s)
  if ! (cd "$D/deploy/prod" && docker compose -f docker-compose.yml --profile siem --profile heavy build "$svc" > "$OUTD/rc1-build-$SHORT-$svc.log" 2>&1); then
    say "BUILD FAILED $svc (see rc1-build-$SHORT-$svc.log): $(tail -3 "$OUTD/rc1-build-$SHORT-$svc.log" | tr '\n' ' ' | cut -c1-200)"
    build_fail=1; addrow "$svc" "$img" - - - - "BUILD FAILED"; break
  fi
  secs=$(( $(date +%s) - t0 )); size=$(docker image ls "$img:$TAG" --format '{{.Size}}')
  # Trivy through the repo's scanner stage (only this image; the report lands in $OUTD)
  ( cd "$R" && SKIP="pip npm bandit gitleaks" SCAN_IMAGES="$img" TP_IMAGE_TAG="$TAG" sh Security/scanners/run_all.sh static > "$OUTD/rc1-scan-$SHORT-$svc.log" 2>&1 )
  rep="$OUTD/trivy-${img}_${TAG}.json"
  counts=$(python3 - "$rep" <<'PYEOF'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    print("no-report - - -"); raise SystemExit
tot = fix = crit = 0
for r in d.get("Results") or []:
    for v in r.get("Vulnerabilities") or []:
        if v.get("Severity") in ("HIGH", "CRITICAL"):
            tot += 1; crit += v.get("Severity") == "CRITICAL"; fix += bool(v.get("FixedVersion"))
print(f"ok {tot} {crit} {fix}")
PYEOF
)
  set -- $counts; rstate=$1; tot=$2; crit=$3; fix=$4
  if [ "$gated" = 1 ]; then
    verdict=$(cd "$R" && python3 Security/exceptions/build_register.py "$OUTD" --verify --expect "$img:$TAG" 2>&1); grc=$?
    open=$(echo "$verdict" | grep -oE '^[0-9]+ open' | head -1 | awk '{print $1}'); open=${open:-?}
    if [ "$grc" -ne 0 ] || [ "$open" != 0 ]; then gate_fail=1; res="GATE FAIL ($open open)"; else res="pass (0 open)"; fi
    echo "$verdict" | head -6 >> "$LOG"
  else
    open="-"; res="not gated (lab agent image; evidence only)"
  fi
  say "   built in ${secs}s, $size; Trivy HIGH+CRITICAL $tot (critical $crit, fixable $fix, report $rstate); register gate: $res"
  addrow "$svc" "$img:$TAG" "$size" "$tot" "$crit" "$fix" "$res"
done
# summary table and JSON
ROWS="$rows" python3 - "$JSON" "$MD" "$SHORT" "$TAG" <<'PYEOF'
import json, os, sys
jp, mp, short, tag = sys.argv[1:5]
recs = []
for line in os.environ.get("ROWS", "").splitlines():
    g = line.split("\t")   # one tab-separated row per image: service, image, size, HIGH+CRIT, critical, fixable, result
    if len(g) == 7:
        recs.append(dict(service=g[0], image=g[1], size=g[2], trivy_high_critical=g[3], critical=g[4], fixable=g[5], result=g[6]))
json.dump({"commit": short, "tag": tag, "images": recs}, open(jp, "w"), indent=2)
lines = [f"rc1 build {short} (tag {tag})", "", "| service | image | size | HIGH+CRIT | critical | fixable | register gate |", "|---|---|---|---:|---:|---:|---|"]
for r in recs:
    lines.append(f"| {r['service']} | {r['image']} | {r['size']} | {r['trivy_high_critical']} | {r['critical']} | {r['fixable']} | {r['result']} |")
open(mp, "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
PYEOF
say "summary: $MD ; JSON: $JSON"
[ "$build_fail" = 0 ] && [ "$gate_fail" = 0 ] && { say "RESULT: ALL BUILT, ALL GATED IMAGES CLEAN"; exit 0; }
say "RESULT: build_fail=$build_fail gate_fail=$gate_fail (see the table)"; exit 1
