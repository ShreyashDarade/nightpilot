#!/usr/bin/env bash
# The rc1 live pass of the console: one ordered script, one JSON report per phase, one summary at the end.
#
#   cd Frontend && bash scripts/rc1-e2e.sh            # all phases A..D (no booked-window specs)
#   bash scripts/rc1-e2e.sh A B                        # only some phases
#   E2E_OUTAGE=1 bash scripts/rc1-e2e.sh E             # phase E: the MailHog outage (a BOOKED window with OPS only)
#   E2E_RELEASE_HOST=<Wazuh agent name> bash scripts/rc1-e2e.sh F   # phase F: really isolates then releases that lab host
#   E2E_SCREENSHOTS=1 bash scripts/rc1-e2e.sh G      # phase G: retake the README pictures on the release build
#   E2E_TUTORIALS=1 bash scripts/rc1-e2e.sh H        # phase H: record the tutorial videos into public/tutorial-media/
#
# BEFORE you run it (the script checks the first two and refuses to go on without you saying so):
#   1. docs/audit/BACKLOG.txt "LOCK:" line must say "free" or name WEB: the phone-width and full phases are CPU/IO heavy. Take the lock (replace the line), release it after.
#   2. OPS has said rc1 is deployed and the stack is idle (no gate, no load test, no PITR drill, no replay).
#   3. C: has room: this script keeps traces OFF and clears test-results after each phase; reports are small JSON.
# Needs: E2E_BASE_URL (default https://triagepilot.localhost:8443) and the scan password file (default deploy/prod/out/security/.scan-password; never printed).
# Everything runs with ONE worker, traces off, against tnt_scan_a (E2E_TENANT=a). Nothing here touches the meas tenants.
# Output: ../docs/audit/scratch/f/rc1/<phase>.json (Playwright JSON), rc1-summary.txt (pass / fail / skipped / every "unverified" annotation with its reason).

set -u
cd "$(dirname "$0")/.."                       # Frontend/
REPO="$(cd .. && pwd)"
export E2E_BASE_URL="${E2E_BASE_URL:-https://triagepilot.localhost:8443}"
export E2E_TENANT="${E2E_TENANT:-a}"
OUT="$REPO/docs/audit/scratch/f/rc1"
mkdir -p "$OUT"
PHASES=("$@"); [ ${#PHASES[@]} -eq 0 ] && PHASES=(A B C D)

echo "== preflight"
LOCK_LINE="$(grep -m1 '^ *LOCK:' "$REPO/docs/audit/BACKLOG.txt" || true)"
echo "   $LOCK_LINE"
case "$LOCK_LINE" in
  *free*|*WEB*) ;;
  *) if [ "${RC1_IGNORE_LOCK:-}" != "1" ]; then echo "   the machine lock is held by someone else: stop (RC1_IGNORE_LOCK=1 only if the supervisor says so)"; exit 2; fi ;;
esac
code="$(curl -sk -o /dev/null -m 15 -w '%{http_code}' "$E2E_BASE_URL/" || true)"
echo "   $E2E_BASE_URL answers HTTP $code"
[ "$code" = "200" ] || [ "$code" = "301" ] || [ "$code" = "302" ] || { echo "   the edge does not answer: stop and ask OPS"; exit 3; }
df -h /c | tail -1 | sed 's/^/   disk: /'

run() {            # run <phase> <name> <spec...>   -> one JSON report per phase
  local phase="$1" name="$2"; shift 2
  echo "== phase $phase: $name"
  PLAYWRIGHT_JSON_OUTPUT_NAME="$OUT/$phase.json" npx playwright test "$@" --workers=1 --trace off --reporter=list,json 2>&1 | tail -60
  rm -rf test-results
}

has() { local p; for p in "${PHASES[@]}"; do [ "$p" = "$1" ] && return 0; done; return 1; }

# A: the pages added this period and the access rules. Short (about 2 min), run first: a failure here is a release blocker.
has A && run A "protection, scans, agent safety, notification rules, pages ack note, service account, account security, about and licences, role gating, auth" \
  e2e/auth.spec.ts e2e/role-gating.spec.ts e2e/protection.spec.ts e2e/scans.spec.ts e2e/agent-safety.spec.ts e2e/notification-rules.spec.ts \
  e2e/pages-ack-note.spec.ts e2e/service-account.spec.ts e2e/account-security.spec.ts e2e/about.spec.ts e2e/release-readiness.spec.ts e2e/rule-license.spec.ts e2e/tutorials-page.spec.ts e2e/report-header.spec.ts e2e/intel-sightings.spec.ts

# B: the flows that create and remove things (each cleans up after itself and FAILS if its cleanup is refused). About 5 min.
has B && run B "console flows, backend wiring, admin console and operations, hunting/intelligence/reports, AI run evidence, CSP" \
  e2e/console-flows.spec.ts e2e/backend-wiring.spec.ts e2e/admin-console.spec.ts e2e/admin-ops.spec.ts e2e/hunting-intel-reports.spec.ts e2e/ai-run-evidence.spec.ts e2e/csp.spec.ts

# C: the real-data flows: a detection rule promoted and run on a real event pair chosen through the live API, and the core triage flow.
has C && run C "rule runtime on real data, core flow" e2e/rule-runtime.spec.ts e2e/core-flow.spec.ts

# D: every page at 390 px and the accessibility sweep. Long (the phone pass alone is up to 30 min): needs the lock.
has D && run D "phone width, accessibility" e2e/phone-width.spec.ts e2e/a11y.spec.ts

# E: OPT IN, a BOOKED window with OPS: it stops MailHog and restarts it itself.
has E && { [ "${E2E_OUTAGE:-}" = "1" ] && run E "outage: MailHog stopped, the console shows it, then recovers" e2e/outage-mailhog.spec.ts || echo "== phase E skipped: set E2E_OUTAGE=1 in a window booked with OPS"; }

# F: OPT IN: really isolates a lab host through the console and releases it again.
has F && { [ -n "${E2E_RELEASE_HOST:-}" ] && run F "isolate and release the named lab host" e2e/release-host.spec.ts || echo "== phase F skipped: set E2E_RELEASE_HOST=<Wazuh agent name of the lab host>"; }

# G: OPT IN, the README pictures on the release build (replaces the demo-tenant pictures): real data of tnt_scan_a, dark theme (light for the overview and hub), phone widths, into docs/audit/scratch/f/shots/.
# Picture 10 (a real promoted rule Running with hits) is taken by the rule-runtime spec, picture 11 (notification rules with plain names) by the screenshots spec; both delete what they create.
has G && { [ "${E2E_SCREENSHOTS:-}" = "1" ] && run G "README pictures on the release build" e2e/screenshots.spec.ts e2e/rule-runtime.spec.ts || echo "== phase G skipped: set E2E_SCREENSHOTS=1 to retake the README pictures"; }

# H: OPT IN, record the tutorial videos on the release build into public/tutorial-media/ (1280x720, one .webm + .json + .vtt per tutorial), shrink any over 3 MB, then write the README copy
# (assets/videos/<id>.webm + poster <id>.png + videos.json; a tutorial with no real data on the stack is recorded NOT and listed). REVIEW EVERY POSTER PNG FOR SECRETS before committing.
# The sign-in is never recorded, no secret or decoy-marker dialog is ever on screen, and the flows use the scan accounts. Commit the files, rebuild the web image.
has H && { [ "${E2E_TUTORIALS:-}" = "1" ] && { run H "tutorial videos" e2e/tutorials/tutorials.spec.ts; node scripts/compress-tutorials.mjs public/tutorial-media || echo "   some recordings are still over 3 MB: shorten their flows"; node scripts/make-readme-videos.mjs ${README_RELEASE_DIFFERS_BY_RECORDINGS:+--release-differs-by-recordings}; ls -la public/tutorial-media ../assets/videos | sed 's/^/   /'; } || echo "== phase H skipped: set E2E_TUTORIALS=1 to record the tutorials"; }

echo "== summary"
# RC1_EXPECT_PRE_POSTGATE=1 (the rc1 run on the image BEFORE the post-gate commit): the report-header spec and the tutorials-page "recordings not on this image" notes are expected, not regressions (rc1-summary.py reads expected.txt)
if [ "${RC1_EXPECT_PRE_POSTGATE:-}" = "1" ]; then
  printf '%s\n' 'report-header.spec.ts|expected on rc1: videos and header fix are post-gate' 'tutorials-page.spec.ts|expected on rc1: videos and header fix are post-gate' > "$OUT/expected.txt"
else
  rm -f "$OUT/expected.txt"
fi
python "$REPO/Frontend/scripts/rc1-summary.py" "$OUT" "${PHASES[@]}" | tee "$OUT/rc1-summary.txt"
