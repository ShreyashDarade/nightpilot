#!/bin/bash
# Lab only. Re-runs the LIVE security scanners that are not destructive (Schemathesis against the OpenAPI spec with read-only methods, ZAP baseline on the console, ZAP API scan) on the running stack and
# reports ONLY what is new compared with the previous results. Run it inside the WSL docker distro, with the machine lock held (the scanners are CPU-heavy: about 15 to 25 minutes).
#
#   bash deploy/scan/security_rerun.sh
#   STAGES="schemathesis" bash deploy/scan/security_rerun.sh        # a subset (run_all.sh stage names: schemathesis zap)
#
# Needs the stack up with the scan profile (stack.sh): the scanners sign in with the scan accounts. Nothing is replayed that writes: Schemathesis keeps its read-only default
# (SCHEMATHESIS_METHODS unset) and ZAP runs the baseline and API scan modes, not the active scan. The previous zap/ and schemathesis/ folders are copied to security/prev-<UTC>/ first, so the compare has
# its input and the evidence of the earlier run is kept. Output: deploy/prod/out/security/rerun-<UTC>.log (the compare report) and the usual zap/ and schemathesis/ folders.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$R/deploy/prod/out/security"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
LOG="$OUT/rerun-$STAMP.log"
STAGES=${STAGES:-"schemathesis zap"}
say() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$LOG"; }
: > "$LOG"
say "security re-run $STAMP: stages [$STAGES]; load $(cut -d' ' -f1 /proc/loadavg); C: free $(df -BG /mnt/c | tail -1 | awk '{print $4}')"
[ "$(docker inspect tp-prod-api-1 --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -c '^TP_LOCAL_LOGIN=1')" = 1 ] || { say "the stack is not the scan stack (TP_LOCAL_LOGIN is not 1): start it through deploy/scan/stack.sh"; exit 2; }
PREV="$OUT/prev-$STAMP"; mkdir -p "$PREV"
for d in zap schemathesis; do [ -d "$OUT/$d" ] && cp -r "$OUT/$d" "$PREV/$d"; done
say "previous results copied to $PREV"
SKIP_LIST="pip npm bandit gitleaks trivy tls nuclei promptfoo syft cosign"
for s in schemathesis zap; do case " $STAGES " in *" $s "*) ;; *) SKIP_LIST="$SKIP_LIST $s";; esac; done
say "run_all.sh live with SKIP=[$SKIP_LIST]"
cd "$R" || exit 2
SKIP="$SKIP_LIST" TP_IMAGE_TAG="${TP_IMAGE_TAG:-$(docker inspect tp-prod-api-1 --format '{{.Config.Image}}' | sed 's/.*://')}" sh Security/scanners/run_all.sh live >> "$LOG" 2>&1
say "run_all.sh exit=$? (non-zero means the scanners reported findings or a stage could not run; the compare below says what is new)"
say "== compare with the previous run (only NEW items are listed)"
python3 deploy/scan/security_compare.py "$PREV" "$OUT" 2>&1 | tee -a "$LOG"
say "done; report $LOG"
