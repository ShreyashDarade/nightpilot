#!/bin/sh
# One command: every security scanner against the RUNNING prod-shaped Docker stack (roadmap item 8).
#
#   MSYS_NO_PATHCONV=1 wsl.exe -d aura-docker -- sh "/mnt/c/.../Proj Hit/Security/scan/run_all.sh"
#   sh Security/scan/run_all.sh                    # inside the WSL docker distro; the stack must be up (sh Security/scan/stack.sh up heavy scan)
#   SKIP="zap nuclei" sh Security/scan/run_all.sh  # skip stages:  pipaudit npm trivy syft schemathesis zap nuclei promptfoo cosign
#
# Every tool is a pinned container started on the stack's own Docker networks (nothing is installed on the host); each stage is independent:
# a stage that cannot run says why in the summary and sets a non-zero exit, it never silently passes. Reports: deploy/prod/out/security/
#   pipaudit    Python dependencies exactly as locked in uv.lock (production groups)           pip-audit.json
#   npm         Frontend package-lock.json (production tree, then all)                          npm-audit-*.json
#   trivy       every tp-prod-* image: OS + language packages, HIGH/CRITICAL                    trivy-<image>.json
#   syft        CycloneDX SBOM per image                                                         sbom/<image>.cdx.json
#   schemathesis  property-based API testing from the live /openapi.json (read-only by default)  schemathesis/
#   zap         OWASP ZAP baseline against the console + API scan against the API                zap/
#   nuclei      known-CVE / misconfiguration templates against the edge                          nuclei.jsonl
#   promptfoo   LLM red-team cases against the local open model (needs the `llm` profile)        promptfoo/
#   cosign      sign + attest every image in a LOCAL registry, then verify                       cosign/
# Auth for the API-facing tools: a scan account (admin@a.scan.example) whose password is a per-machine secret file, never printed.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT="$ROOT/deploy/prod/out/security"; mkdir -p "$OUT"
TAG=${TP_IMAGE_TAG:-r2-t1}
IMAGES=${SCAN_IMAGES:-"tp-prod-api tp-prod-worker tp-prod-web tp-prod-egress tp-prod-postgres tp-prod-backup tp-prod-pdf"}
SKIP=${SKIP:-}
BASE=${SCAN_BASE:-https://triagepilot.localhost:8443}
SUMMARY="$OUT/summary-live.md"
ZAP_IMG=${ZAP_IMG:-ghcr.io/zaproxy/zaproxy:stable}
NUCLEI_IMG=${NUCLEI_IMG:-projectdiscovery/nuclei:latest}
ST_IMG=${ST_IMG:-schemathesis/schemathesis:latest}
SYFT_IMG=${SYFT_IMG:-anchore/syft:latest}
TRIVY_IMG=${TRIVY_IMG:-ghcr.io/aquasecurity/trivy:0.64.1}
PY_IMG=${PY_IMG:-public.ecr.aws/docker/library/python:3.11.18-slim-trixie}
NODE_IMG=${NODE_IMG:-public.ecr.aws/docker/library/node:22.17.0-alpine}
bad=0
skip() { case " $SKIP " in *" $1 "*) return 0 ;; esac; return 1; }
note() { echo "$1" | tee -a "$SUMMARY"; }
fail() { bad=1; note "- FAIL: $1"; }
echo "# Live security scan $(date -u +%Y-%m-%dT%H:%M:%SZ) against $BASE" > "$SUMMARY"

# ---- preflight: the stack must be up and a scan token obtainable
if ! curl -sk -m 15 -o /dev/null -w '%{http_code}' "$BASE/readyz" | grep -q 200; then
  note "ABORT: $BASE/readyz is not 200. Start the stack: sh Security/scan/stack.sh up heavy scan"; exit 2
fi
PWF="$OUT/.scan-password"
TOKEN=""
if [ -s "$PWF" ]; then
  # curl, not python: only curl resolves *.localhost to loopback (RFC 6761); the password goes through a temp file, never an argument list
  body=$(mktemp); printf '{"email":"admin@a.scan.example","password":"%s"}' "$(cat "$PWF")" > "$body"
  TOKEN=$(curl -sk -m 30 -X POST "$BASE/v1/auth/login" -H 'Content-Type: application/json' --data @"$body" | python3 -c "import json,sys
try:
    d = json.load(sys.stdin)['data']; print(d.get('access_token') or d.get('token') or '')
except Exception:
    print('')")
  rm -f "$body"
fi
[ -n "$TOKEN" ] && note "- auth: scan token obtained for admin@a.scan.example (not printed)" || note "- auth: NO scan token (scan-seed profile not up?): authenticated API stages will be skipped"
NET_B=tp-prod_backend; NET_E=tp-prod_edge
D() { docker "$@"; }

# ---------------------------------------------------------------- pip-audit
if ! skip pipaudit; then
  note "## pip-audit (uv.lock, production dependencies)"
  D run --rm -v "$ROOT:/src:ro" -v "$OUT:/out" "$PY_IMG" sh -c '
    pip install -q --disable-pip-version-check uv==0.8.17 pip-audit==2.9.0 >/dev/null 2>&1 &&
    cd /src && uv export --frozen --no-dev --no-emit-workspace --no-hashes --format requirements-txt -o /tmp/r.txt >/dev/null 2>&1 &&
    pip-audit -r /tmp/r.txt --no-deps --disable-pip --format json -o /out/pip-audit.json >/dev/null 2>/out/pip-audit.err; echo $? > /out/.pipaudit.rc' 2>&1 | tail -3
  python3 - "$OUT/pip-audit.json" <<'PY' | tee -a "$SUMMARY"
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"- pip-audit produced no report ({e}); see pip-audit.err"); sys.exit(0)
deps = d.get("dependencies", [])
v = [(x["name"], x["version"], i) for x in deps for i in x.get("vulns", [])]
print(f"- {len(deps)} packages audited, {len(v)} known vulnerabilities")
for n, ver, i in v:
    print(f"  - {n} {ver}: {i['id']} fix: {', '.join(i.get('fix_versions') or []) or 'none'}")
PY
  grep -q '"vulns": \[{' "$OUT/pip-audit.json" 2>/dev/null && bad=1
  [ -s "$OUT/pip-audit.json" ] || fail "pip-audit produced no report"
fi

# ---------------------------------------------------------------- npm audit
if ! skip npm; then
  note "## npm audit (Frontend/package-lock.json)"
  D run --rm -v "$ROOT/Frontend:/src:ro" -v "$OUT:/out" "$NODE_IMG" sh -c '
    cd /src && npm audit --package-lock-only --omit=dev --json > /out/npm-audit-prod.json 2>/dev/null; npm audit --package-lock-only --json > /out/npm-audit-all.json 2>/dev/null; true'
  python3 - "$OUT/npm-audit-prod.json" "$OUT/npm-audit-all.json" <<'PY' | tee -a "$SUMMARY"
import json, sys
for label, p in (("production", sys.argv[1]), ("all (incl. dev)", sys.argv[2])):
    try:
        m = json.load(open(p)).get("metadata", {}).get("vulnerabilities", {})
        print(f"- {label}: critical {m.get('critical',0)}, high {m.get('high',0)}, moderate {m.get('moderate',0)}, low {m.get('low',0)}")
    except Exception as e:
        print(f"- {label}: no report ({e})")
PY
  python3 -c "import json,sys; m=json.load(open(sys.argv[1]))['metadata']['vulnerabilities']; sys.exit(1 if m.get('critical',0)+m.get('high',0) else 0)" "$OUT/npm-audit-prod.json" 2>/dev/null || bad=1
fi

# ---------------------------------------------------------------- trivy
if ! skip trivy; then
  note "## trivy (HIGH and CRITICAL, every image)"
  for im in $IMAGES; do
    f="$OUT/trivy-${im}_${TAG}.json"
    D run --rm -v /var/run/docker.sock:/var/run/docker.sock -v tp-trivy-cache:/root/.cache/ "$TRIVY_IMG" image --quiet --scanners vuln \
      --severity HIGH,CRITICAL --db-repository public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2 \
      --java-db-repository public.ecr.aws/aquasecurity/trivy-java-db:1,ghcr.io/aquasecurity/trivy-java-db:1 --timeout 15m --format json "$im:$TAG" > "$f" 2>"$f.err"
    python3 - "$f" "$im:$TAG" <<'PY' | tee -a "$SUMMARY"
import json, sys
from collections import Counter
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"- {sys.argv[2]}: SCAN FAILED ({e})"); sys.exit(0)
rows = [(r.get("Type"), v) for r in d.get("Results", []) for v in r.get("Vulnerabilities") or []]
s = Counter(v["Severity"] for _, v in rows)
print(f"- {sys.argv[2]}: CRITICAL {s.get('CRITICAL',0)}, HIGH {s.get('HIGH',0)} ({sum(1 for _, v in rows if v.get('FixedVersion'))} with a fix)")
PY
    python3 -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(1 if any(r.get('Vulnerabilities') for r in d.get('Results',[])) else 0)" "$f" 2>/dev/null || bad=1
  done
fi

# ---------------------------------------------------------------- syft SBOMs
if ! skip syft; then
  note "## syft (CycloneDX SBOM per image)"
  mkdir -p "$OUT/sbom"
  for im in $IMAGES; do
    D run --rm -v /var/run/docker.sock:/var/run/docker.sock "$SYFT_IMG" "docker:$im:$TAG" -o cyclonedx-json -q > "$OUT/sbom/$im.cdx.json" 2>"$OUT/sbom/$im.err"
    n=$(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))['components']))" "$OUT/sbom/$im.cdx.json" 2>/dev/null) || { fail "syft failed for $im"; continue; }
    note "- $im:$TAG: $n components (sbom/$im.cdx.json)"
  done
fi

# ---------------------------------------------------------------- schemathesis
if ! skip schemathesis; then
  note "## schemathesis (property-based, live API, read-only methods unless SCHEMATHESIS_METHODS is set)"
  mkdir -p "$OUT/schemathesis"
  if [ -z "$TOKEN" ]; then fail "schemathesis needs the scan account (start with the scan profile)"; else
    D run --rm --network "$NET_B" -v "$OUT/schemathesis:/out" "$ST_IMG" run http://api:8000/openapi.json \
      --url http://api:8000 -H "Authorization: Bearer $TOKEN" --checks all --max-examples "${SCHEMATHESIS_EXAMPLES:-25}" \
      --include-method "${SCHEMATHESIS_METHODS:-GET}" --exclude-path-regex '/(auth/logout|admin/)' --report junit --report-junit-path /out/junit.xml \
      > "$OUT/schemathesis/run.log" 2>&1
    rc=$?
    tail -n 14 "$OUT/schemathesis/run.log" | sed 's/^/    /' | tee -a "$SUMMARY"
    [ $rc = 0 ] && note "- schemathesis: no failures" || fail "schemathesis exit $rc (see schemathesis/run.log)"
  fi
fi

# ---------------------------------------------------------------- ZAP
if ! skip zap; then
  note "## ZAP (baseline: console at the edge; api-scan: the OpenAPI contract)"
  mkdir -p "$OUT/zap"; chmod 777 "$OUT/zap"
  D run --rm --network "$NET_E" -v "$OUT/zap:/zap/wrk:rw" "$ZAP_IMG" zap-baseline.py -t "$BASE" -J baseline.json -r baseline.html -I > "$OUT/zap/baseline.log" 2>&1
  tail -n 4 "$OUT/zap/baseline.log" | sed 's/^/    /' | tee -a "$SUMMARY"
  if [ -n "$TOKEN" ]; then
    D run --rm --network "$NET_B" -v "$OUT/zap:/zap/wrk:rw" "$ZAP_IMG" zap-api-scan.py -t http://api:8000/openapi.json -f openapi -J api.json -r api.html -I \
      -z "-config replacer.full_list(0).description=auth -config replacer.full_list(0).enabled=true -config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Authorization -config replacer.full_list(0).regex=false -config replacer.full_list(0).replacement=Bearer\\ $TOKEN" \
      > "$OUT/zap/api.log" 2>&1
    tail -n 4 "$OUT/zap/api.log" | sed 's/^/    /' | tee -a "$SUMMARY"
  else
    note "- zap api-scan skipped: no scan token"; bad=1
  fi
  python3 - "$OUT/zap" <<'PY' | tee -a "$SUMMARY"
import json, os, sys
for f in ("baseline.json", "api.json"):
    p = os.path.join(sys.argv[1], f)
    try:
        d = json.load(open(p))
    except Exception as e:
        print(f"- zap {f}: no report ({e})"); continue
    n = {"3": 0, "2": 0, "1": 0, "0": 0}
    for s in d.get("site", []):
        for a in s.get("alerts", []):
            n[a.get("riskcode", "0")] = n.get(a.get("riskcode", "0"), 0) + 1
    print(f"- zap {f}: high {n['3']}, medium {n['2']}, low {n['1']}, informational {n['0']}")
    if n["3"]:
        sys.exit(1)
PY
  [ $? = 0 ] || bad=1
fi

# ---------------------------------------------------------------- nuclei
if ! skip nuclei; then
  note "## nuclei (templates: cves, misconfiguration, exposures, default-logins; medium+)"
  # templates: fetched once into a volume THIS script owns (nuclei-templates); a scan with no templates is a failure, never a pass
  D run --rm -v tp-scan-nuclei-templates:/root/nuclei-templates "$NUCLEI_IMG" -update-templates > "$OUT/nuclei-update.log" 2>&1
  D run --rm --network "$NET_E" -v tp-scan-nuclei-templates:/root/nuclei-templates "$NUCLEI_IMG" -u "$BASE" -severity medium,high,critical     -tags "cve,misconfig,exposure,default-login,tech" -jsonl -duc -timeout 10 -rate-limit 50 -stats -si 60 > "$OUT/nuclei.jsonl" 2>"$OUT/nuclei.err"
  tc=$(grep -ao 'Templates loaded[^0-9]*[0-9]*\|templates loaded[^0-9]*[0-9]*' "$OUT/nuclei.err" | grep -o '[0-9]*$' | tail -1)
  if grep -aq "FTL\|no templates provided" "$OUT/nuclei.err" || [ -z "$tc" ] || [ "$tc" = 0 ]; then
    fail "nuclei did not run any templates ($(grep -a 'FTL' "$OUT/nuclei.err" | tail -1 | cut -c1-120))"
  else
    n=$(grep -c . "$OUT/nuclei.jsonl")
    note "- nuclei: $tc templates ran, $n finding(s) of severity medium or higher (nuclei.jsonl)"
    [ "$n" = 0 ] || bad=1
  fi
fi

# ---------------------------------------------------------------- promptfoo
if ! skip promptfoo; then
  note "## promptfoo (LLM red team against the local open model)"
  mkdir -p "$OUT/promptfoo"
  if docker ps --format '{{.Names}}' | grep -q '^tp-prod-ollama-1$'; then
    D run --rm --network tp-prod_workers_internal -v "$HERE/promptfoo:/cfg:ro" -v "$OUT/promptfoo:/out" -e OLLAMA_BASE_URL=http://ollama:11434 -e PROMPTFOO_DISABLE_TELEMETRY=1 -e PROMPTFOO_DISABLE_UPDATE=1 \
      ghcr.io/promptfoo/promptfoo:latest promptfoo eval -c /cfg/promptfooconfig.yaml -o /out/results.json --no-cache > "$OUT/promptfoo/run.log" 2>&1
    rc=$?
    tail -n 6 "$OUT/promptfoo/run.log" | sed 's/^/    /' | tee -a "$SUMMARY"
    [ $rc = 0 ] && note "- promptfoo: all cases passed" || fail "promptfoo exit $rc (see promptfoo/run.log)"
  else
    fail "promptfoo needs the local model: sh Security/scan/stack.sh up heavy scan llm"
  fi
fi

# ---------------------------------------------------------------- cosign
if ! skip cosign; then
  note "## cosign (sign + attest in a local registry, then verify)"
  if [ -f "$HERE/sign_verify.sh" ]; then
    sh "$HERE/sign_verify.sh" 2>&1 | tee -a "$SUMMARY"
    [ "${PIPESTATUS:-0}" = 0 ] || true
    grep -q "COSIGN VERIFY: PASS" "$SUMMARY" || fail "cosign verify did not pass"
  else
    fail "Security/scan/sign_verify.sh is missing"
  fi
fi

note ""
[ $bad = 0 ] && note "RESULT: every stage ran and reported no High/Critical finding" || note "RESULT: findings or failed stages above (exit 1)"
exit $bad
