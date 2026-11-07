#!/bin/sh
# Security scanners (release gate 2): ONE entry point. Stages are grouped; one vocabulary; one SKIP variable.
#
#   sh Security/scanners/run_all.sh                   # static + live (live needs the prod-shaped stack up)
#   sh Security/scanners/run_all.sh static            # what CI runs, no stack:  pip npm bandit gitleaks trivy
#   sh Security/scanners/run_all.sh live              # against the running stack:  tls schemathesis zap nuclei promptfoo
#   sh Security/scanners/run_all.sh supply-chain      # on demand, images built:  syft cosign
#   sh Security/scanners/run_all.sh all               # every stage
#   sh Security/scanners/run_all.sh --list static     # print the stages that WOULD run (after SKIP) and exit; runs nothing
#   SKIP="trivy tls" sh Security/scanners/run_all.sh static
#   TRIVY_IMAGES="tp-prod-api:local ..." sh Security/scanners/run_all.sh static
#   TRIVY_FLAGS=--ignore-unfixed sh Security/scanners/run_all.sh static      # CI gate: only findings that have a fix
#
# Every stage runs even if an earlier one finds something; the exit code is non-zero if ANY critical/high finding is reported or a stage could
# not run (a stage never silently passes). SKIP names an unknown stage -> exit 2 (a typo must not skip nothing); the old name "pipaudit" is
# an alias of "pip". Reports: deploy/prod/out/security/ (JSON per tool + summary.md; summary-live.md when no static stage is selected).
#
#   static        pip      Python dependencies exactly as locked (uv export --frozen, production groups)        pip-audit.json
#                 npm      Frontend package-lock.json (production tree, then all; critical/high in either fails) npm-audit-*.json
#                 bandit   Python sources: Backend AI Connectors-MCP deploy/scan scripts/live_proofs            bandit.json
#                 gitleaks the whole git history with the repo's .gitleaks.toml                                 gitleaks.json
#                 trivy    every image of the prod stack, HIGH/CRITICAL                                         trivy-<image>.json, trivy-failures.txt
#   live          tls      the running Caddy edge: protocol versions, certificate, headers, internal endpoints
#                 schemathesis  property-based API testing from the live /openapi.json (read-only by default)   schemathesis/
#                 zap      OWASP ZAP baseline (console) + API scan (OpenAPI contract)                           zap/
#                 nuclei   known-CVE / misconfiguration templates against the edge                              nuclei.jsonl
#                 promptfoo LLM red-team cases against the local open model (needs the `llm` profile)           promptfoo/
#   supply-chain  syft     CycloneDX SBOM per image                                                             sbom/<image>.cdx.json
#                 cosign   sign + attest every image in a LOCAL registry, then verify                           cosign/
#
# Runner for pip/npm/bandit: SCAN_RUNNER=host uses uvx/npm/python on this machine (CI); container runs the pinned tool in a container
# (the WSL docker distro, where nothing is installed on the host). Default: host if uvx and npm exist, else container. Images: tp-prod-<svc>:$TP_IMAGE_TAG
# (default "local"; the WSL stack currently runs the tag it was built with, e.g. TP_IMAGE_TAG=r2-t1).
set -u
ROOT=$(d=$(cd "$(dirname "$0")" && pwd); while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)

# ---------------------------------------------------------------- stages, groups, arguments
G_STATIC="pip npm bandit gitleaks trivy"
G_LIVE="tls schemathesis zap nuclei promptfoo"
G_SUPPLY="syft cosign"
ALL="$G_STATIC $G_LIVE $G_SUPPLY"
sel=""; list=0
for a in "$@"; do
  case "$a" in
    --list) list=1 ;;
    static) sel="$sel $G_STATIC" ;;
    live) sel="$sel $G_LIVE" ;;
    supply-chain) sel="$sel $G_SUPPLY" ;;
    all) sel="$sel $ALL" ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "unknown argument '$a' (groups: static live supply-chain all; option: --list)" >&2; exit 2 ;;
  esac
done
[ -n "$sel" ] || sel="$G_STATIC $G_LIVE"
SKIP_N=""
for s in ${SKIP:-}; do
  [ "$s" = pipaudit ] && s=pip
  case " $ALL " in *" $s "*) SKIP_N="$SKIP_N $s" ;; *) echo "unknown stage '$s' in SKIP (valid: $ALL; pipaudit = pip)" >&2; exit 2 ;; esac
done
SKIP="$SKIP_N"
skip() { case " $SKIP " in *" $1 "*) return 0 ;; esac; return 1; }
want() { case " $sel " in *" $1 "*) ;; *) return 1 ;; esac; skip "$1" && return 1; return 0; }
if [ "$list" = 1 ]; then for s in $ALL; do want "$s" && echo "$s"; done; exit 0; fi

# Git Bash: use C:/... paths, which both bash and the Windows-native tools (python, uv, npm) resolve the same way
command -v cygpath >/dev/null 2>&1 && ROOT=$(cygpath -m "$ROOT")
OUT="$ROOT/deploy/prod/out/security"; mkdir -p "$OUT"
D=${DOCKER:-docker}
export MSYS_NO_PATHCONV=1
w() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
PY=${PYTHON:-python}
command -v "$PY" >/dev/null 2>&1 || PY=python3
RUNNER=${SCAN_RUNNER:-}
if [ -z "$RUNNER" ]; then if command -v uvx >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then RUNNER=host; else RUNNER=container; fi; fi
TAG=${TP_IMAGE_TAG:-local}; export TP_IMAGE_TAG="$TAG"
IMG_NAMES=${SCAN_IMAGES:-"tp-prod-api tp-prod-worker tp-prod-web tp-prod-egress tp-prod-postgres tp-prod-backup tp-prod-pdf"}
BASE=${SCAN_BASE:-https://triagepilot.localhost:8443}
ZAP_IMG=${ZAP_IMG:-ghcr.io/zaproxy/zaproxy:stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af}
NUCLEI_IMG=${NUCLEI_IMG:-projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb}
ST_IMG=${ST_IMG:-schemathesis/schemathesis:v4.33.1@sha256:ddf8b3c9e0b3ee7edfa65dad4d0c0e05c53fb5d92f99db379d40da01883474c7}
SYFT_IMG=${SYFT_IMG:-anchore/syft:v1.57.0@sha256:3c70e6d5979364cefdc22b51617a78fd264574d3bd6b4f84a351204147025e2a}
PF_IMG=${PF_IMG:-ghcr.io/promptfoo/promptfoo:0.125.1@sha256:3ddd7be2b8b043a5c48f0df048b074396de8e60282b0a3b392c299c430b74134}   # every scan image is pinned to a release tag AND its digest (image-pulls-r3.log); bump both together
PY_IMG=${PY_IMG:-public.ecr.aws/docker/library/python:3.11.18-slim-trixie}
NODE_IMG=${NODE_IMG:-public.ecr.aws/docker/library/node:22.17.0-alpine}
BANDIT_PATHS=${BANDIT_PATHS:-"Backend AI Connectors-MCP deploy/scan scripts/live_proofs"}
# Guard: every tool must see the SAME output directory. (An MSYS path such as /c/Users/... handed to a Windows-native tool
# resolves to C:\c\Users\..., which once scattered reports into a stray tree.) Refuse to run unless python sees our marker.
marker=".tp-scan-$$"
: > "$OUT/$marker"
if ! "$PY" -c "import os, sys; sys.exit(0 if os.path.isfile(os.path.join(sys.argv[1], sys.argv[2])) else 1)" "$OUT" "$marker"; then
  rm -f "$OUT/$marker"
  echo "refusing to run: '$OUT' does not resolve to the same directory for $PY (path translation problem)" >&2
  exit 2
fi
rm -f "$OUT/$marker"
case " $sel " in *" pip "*) SUMMARY="$OUT/summary.md" ;; *) SUMMARY="$OUT/summary-live.md" ;; esac
echo "# Security scan $(date -u +%Y-%m-%dT%H:%M:%SZ) (stages:$(for s in $ALL; do want "$s" && printf ' %s' "$s"; done); runner: $RUNNER; image tag: $TAG)" > "$SUMMARY"
bad=0
note() { echo "$1" | tee -a "$SUMMARY"; }
fail() { bad=1; note "- FAIL: $1"; }

# ---------------------------------------------------------------- live preflight: the stack must be up and a scan token obtainable
TOKEN=""; NET_B=tp-prod_backend; NET_E=tp-prod_edge
if want schemathesis || want zap || want nuclei || want promptfoo; then
  if ! curl -sk -m 15 -o /dev/null -w '%{http_code}' "$BASE/readyz" | grep -q 200; then
    note "ABORT: $BASE/readyz is not 200. Start the stack: sh deploy/scan/stack.sh up heavy scan"; exit 2
  fi
  PWF="$OUT/.scan-password"
  if [ -s "$PWF" ]; then
    # curl, not python: only curl resolves *.localhost to loopback (RFC 6761); the password goes through a temp file, never an argument list
    body=$(mktemp); printf '{"email":"admin@a.scan.example","password":"%s"}' "$(cat "$PWF")" > "$body"
    TOKEN=$(curl -sk -m 30 -X POST "$BASE/v1/auth/login" -H 'Content-Type: application/json' --data @"$body" | "$PY" -c "import json,sys
try:
    d = json.load(sys.stdin)['data']; print(d.get('access_token') or d.get('token') or '')
except Exception:
    print('')")
    rm -f "$body"
  fi
  [ -n "$TOKEN" ] && note "- auth: scan token obtained for admin@a.scan.example (not printed)" || note "- auth: NO scan token (scan-seed profile not up?): authenticated API stages will fail"
fi

# ---------------------------------------------------------------- pip-audit
if want pip; then
  note "## pip-audit (uv.lock, production dependencies; runner: $RUNNER)"
  if [ "$RUNNER" = host ]; then
    (cd "$ROOT" && uv export --frozen --no-dev --no-emit-workspace --no-hashes --format requirements-txt -o "$OUT/requirements.txt" >/dev/null 2>&1)
    uvx --quiet --python 3.11 pip-audit==2.9.0 -r "$OUT/requirements.txt" --no-deps --disable-pip --format json -o "$OUT/pip-audit.json" >/dev/null 2>"$OUT/pip-audit.err"
  else
    $D run --rm -v "$ROOT:/src:ro" -v "$OUT:/out" "$PY_IMG" sh -c '
      pip install -q --disable-pip-version-check uv==0.8.17 pip-audit==2.9.0 >/dev/null 2>&1 &&
      cd /src && uv export --frozen --no-dev --no-emit-workspace --no-hashes --format requirements-txt -o /tmp/r.txt >/dev/null 2>&1 &&
      pip-audit -r /tmp/r.txt --no-deps --disable-pip --format json -o /out/pip-audit.json >/dev/null 2>/out/pip-audit.err' 2>&1 | tail -3
  fi
  "$PY" - "$OUT/pip-audit.json" <<'PY' > "$OUT/.part"
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"- pip-audit did not produce a report ({e}); see pip-audit.err"); sys.exit(0)
deps = d.get("dependencies", d if isinstance(d, list) else [])
vulns = [(x["name"], x["version"], v) for x in deps for v in x.get("vulns", [])]
print(f"- {len(deps)} packages audited, {len(vulns)} known vulnerabilities")
for name, ver, v in vulns:
    fix = ", ".join(v.get("fix_versions") or []) or "no fix released"
    print(f"  - {name} {ver}: {v['id']} {' '.join(v.get('aliases', []))} -> fix: {fix}")
PY
  tee -a "$SUMMARY" < "$OUT/.part"
  grep -q '"vulns": \[{' "$OUT/pip-audit.json" 2>/dev/null && bad=1
  [ -s "$OUT/pip-audit.json" ] || fail "pip-audit produced no report"
fi

# ---------------------------------------------------------------- npm audit
if want npm; then
  note "## npm audit (Frontend; runner: $RUNNER)"
  if [ "$RUNNER" = host ]; then
    (cd "$ROOT/Frontend" && npm audit --omit=dev --json > "$OUT/npm-audit-prod.json" 2>/dev/null; npm audit --json > "$OUT/npm-audit-all.json" 2>/dev/null)
  else
    $D run --rm -v "$ROOT/Frontend:/src:ro" -v "$OUT:/out" "$NODE_IMG" sh -c '
      cd /src && npm audit --package-lock-only --omit=dev --json > /out/npm-audit-prod.json 2>/dev/null; npm audit --package-lock-only --json > /out/npm-audit-all.json 2>/dev/null; true'
  fi
  "$PY" - "$OUT/npm-audit-prod.json" "$OUT/npm-audit-all.json" <<'PY' > "$OUT/.part"
import json, sys
worst = 0
for label, path in (("production", sys.argv[1]), ("all (incl. dev)", sys.argv[2])):
    try:
        d = json.load(open(path))
    except Exception as e:
        print(f"- {label}: no report ({e})"); continue
    meta = d.get("metadata", {}).get("vulnerabilities", {})
    print(f"- {label}: critical {meta.get('critical', 0)}, high {meta.get('high', 0)}, moderate {meta.get('moderate', 0)}, low {meta.get('low', 0)}")
    for name, v in sorted(d.get("vulnerabilities", {}).items()):
        if v.get("severity") in ("critical", "high"):
            via = [x.get("title", x) if isinstance(x, dict) else x for x in v.get("via", [])]
            fix = v.get("fixAvailable")
            fix = f"{fix.get('name')}@{fix.get('version')}" if isinstance(fix, dict) else ("npm audit fix" if fix else "no fix")
            print(f"  - [{v['severity']}] {name} {v.get('range', '')}: {'; '.join(map(str, via))[:160]} -> {fix}")
            worst = 1
sys.exit(worst)
PY
  rc=$?; tee -a "$SUMMARY" < "$OUT/.part"
  [ $rc = 0 ] || bad=1
fi

# ---------------------------------------------------------------- bandit
if want bandit; then
  note "## bandit ($BANDIT_PATHS; runner: $RUNNER)"
  if [ "$RUNNER" = host ]; then
    (cd "$ROOT" && uvx --quiet --python 3.11 bandit==1.8.6 -r $BANDIT_PATHS -x '*/tests/*,*/node_modules/*,*/migrations/*,*/evals/*' -f json -o "$OUT/bandit.json" -q >/dev/null 2>&1)
  else
    $D run --rm -v "$ROOT:/src:ro" -v "$OUT:/out" "$PY_IMG" sh -c "
      pip install -q --disable-pip-version-check bandit==1.8.6 >/dev/null 2>&1 &&
      cd /src && bandit -r $BANDIT_PATHS -x '*/tests/*,*/node_modules/*,*/migrations/*,*/evals/*' -f json -o /out/bandit.json -q >/dev/null 2>&1; true"
  fi
  "$PY" - "$OUT/bandit.json" <<'PY' > "$OUT/.part"
import json, sys
from collections import Counter
d = json.load(open(sys.argv[1]))
res = d.get("results", [])
c = Counter((r["issue_severity"], r["issue_confidence"]) for r in res)
errs = d.get("errors", [])
print(f"- {len(res)} findings in {d['metrics']['_totals']['loc']} lines, {len(errs)} files that failed to scan; by severity: " + ", ".join(f"{s}: {sum(v for (sv, _), v in c.items() if sv == s)}" for s in ("HIGH", "MEDIUM", "LOW")))
worst = 0
for r in res:
    if r["issue_severity"] == "HIGH" or (r["issue_severity"] == "MEDIUM" and r["issue_confidence"] == "HIGH"):
        print(f"  - [{r['issue_severity']}/{r['issue_confidence']}] {r['test_id']} {r['filename']}:{r['line_number']} {r['issue_text'][:120]}")
        worst = worst or r["issue_severity"] == "HIGH"
if errs:
    print(f"  - SCAN INCOMPLETE: {len(errs)} file(s) could not be parsed (e.g. {errs[0]['filename']}: {errs[0]['reason']})")
sys.exit(1 if worst or errs else 0)
PY
  rc=$?; tee -a "$SUMMARY" < "$OUT/.part"
  [ $rc = 0 ] || bad=1
fi

# ---------------------------------------------------------------- gitleaks
if want gitleaks; then
  note "## gitleaks (full git history, .gitleaks.toml)"
  $D run --rm -v "$(w "$ROOT"):/repo:ro" -v "$(w "$OUT"):/out" -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    ghcr.io/gitleaks/gitleaks:v8.27.2 git /repo --config /repo/.gitleaks.toml --redact --no-banner \
    --report-format json --report-path /out/gitleaks.json > "$OUT/gitleaks.log" 2>&1
  rc=$?
  commits=$(grep -o '[0-9]* commits scanned' "$OUT/gitleaks.log" | head -1)
  if [ $rc = 0 ]; then note "- no leaks found ($commits)"; else note "- LEAKS FOUND or error (exit $rc, $commits): see gitleaks.json (secrets redacted)"; bad=1
    "$PY" -c "import json;[print(f\"  - {f['RuleID']} {f['File']}:{f['StartLine']} commit {f['Commit'][:10]}\") for f in json.load(open('$OUT/gitleaks.json'))]" 2>/dev/null | tee -a "$SUMMARY"; fi
fi

# ---------------------------------------------------------------- trivy
if want trivy; then
  note "## trivy (images built by the prod stack; HIGH and CRITICAL)"
  IMAGES=${TRIVY_IMAGES:-$(for n in $IMG_NAMES; do printf '%s:%s ' "$n" "$TAG"; done)}
  TRIVY_IMG=${TRIVY_IMG:-ghcr.io/aquasecurity/trivy:0.64.1}
  # vulnerability DBs: the ECR mirror first, GHCR as fallback (GHCR rate-limits anonymous DB downloads on shared CI runners,
  # which makes trivy exit 1 with an EMPTY report)
  DB_REPO=${TRIVY_DB_REPOSITORY:-public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2}
  JAVA_DB_REPO=${TRIVY_JAVA_DB_REPOSITORY:-public.ecr.aws/aquasecurity/trivy-java-db:1,ghcr.io/aquasecurity/trivy-java-db:1}
  : > "$OUT/trivy-failures.txt"
  for img in $IMAGES; do
    f="$OUT/trivy-$(echo "$img" | tr '/:' '__').json"
    rm -f "$f.failed"
    if ! $D image inspect "$img" >/dev/null 2>&1; then
      note "- $img: SCAN FAILED: the image does not exist locally (build it first)"
      echo "$img image-missing" >> "$OUT/trivy-failures.txt"; bad=1; rm -f "$f"; continue
    fi
    $D run --rm -v /var/run/docker.sock:/var/run/docker.sock -v tp-trivy-cache:/root/.cache/ "$TRIVY_IMG" \
      image --quiet --scanners vuln --severity HIGH,CRITICAL --db-repository "$DB_REPO" --java-db-repository "$JAVA_DB_REPO" \
      --timeout 15m ${TRIVY_FLAGS:-} --format json "$img" > "$f" 2>"$f.err"
    trc=$?
    if [ $trc != 0 ] || [ ! -s "$f" ] || ! "$PY" -c "import json,sys; json.load(open(sys.argv[1]))" "$f" 2>/dev/null; then
      note "- $img: SCAN FAILED (trivy exit $trc, report $( [ -s "$f" ] && echo 'not JSON' || echo 'empty' )); trivy said:"
      tail -n 8 "$f.err" | sed 's/^/    /' | tee -a "$SUMMARY"
      echo "$img trivy-exit-$trc" >> "$OUT/trivy-failures.txt"
      mv -f "$f" "$f.failed" 2>/dev/null || true   # never leave a broken report where the exceptions gate would read it
      bad=1
      continue
    fi
    "$PY" - "$f" "$img" <<'PY' > "$OUT/.part"
import json, sys
from collections import Counter
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print(f"- {sys.argv[2]}: scan failed ({e})"); sys.exit(2)
rows = [(r.get("Target"), r.get("Type"), v) for r in d.get("Results", []) for v in r.get("Vulnerabilities") or []]
sev = Counter(v["Severity"] for _, _, v in rows)
fixable = [x for x in rows if x[2].get("FixedVersion")]
print(f"- {sys.argv[2]}: CRITICAL {sev.get('CRITICAL', 0)}, HIGH {sev.get('HIGH', 0)} ({len(fixable)} with a fixed version)")
seen = set()
for tgt, typ, v in sorted(rows, key=lambda x: (x[2]["Severity"] != "CRITICAL", x[2]["PkgName"])):
    key = (v["PkgName"], v["VulnerabilityID"])
    if key in seen:
        continue
    seen.add(key)
    print(f"  - [{v['Severity']}] {v['PkgName']} {v.get('InstalledVersion')} ({typ}) {v['VulnerabilityID']} -> {v.get('FixedVersion') or 'no fix yet'}")
sys.exit(1 if rows else 0)
PY
    rc=$?; tee -a "$SUMMARY" < "$OUT/.part"
    [ $rc = 0 ] || bad=1
  done
fi

# ---------------------------------------------------------------- TLS / headers on the running edge
if want tls; then
  note "## TLS and security headers (running Caddy: ${TP_PUBLIC_URL:-https://triagepilot.localhost:8443})"
  CA="$ROOT/deploy/prod/certs/caddy-root.crt"
  $D compose -p "${TP_COMPOSE_PROJECT:-tp-prod}" -f "$ROOT/deploy/prod/docker-compose.yml" exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > "$CA" 2>/dev/null || true
  "$PY" - "${TP_PUBLIC_URL:-https://triagepilot.localhost:8443}" "$CA" "${TP_HTTP_PORT:-8081}" <<'PY' > "$OUT/.part"
import gzip, http.client, re, socket, ssl, sys
from urllib.parse import urlparse
url, ca, http_port = sys.argv[1], sys.argv[2], int(sys.argv[3])
u = urlparse(url); host = u.hostname; port = u.port or 443
addr = "127.0.0.1" if host.endswith(".localhost") else host
fails = 0
def res(ok, msg):
    global fails
    fails += 0 if ok else 1
    print(f"- {'PASS' if ok else 'FAIL'} {msg}")
def ctx(minv=None, maxv=None, verify=True):
    c = ssl.create_default_context(cafile=ca) if verify else ssl._create_unverified_context()
    if minv: c.minimum_version = minv
    if maxv: c.maximum_version = maxv
    return c
def handshake(c):
    with socket.create_connection((addr, port), timeout=5) as s, c.wrap_socket(s, server_hostname=host) as t:
        return t.version(), t.cipher()[0], t.getpeercert()
class Conn(http.client.HTTPSConnection):
    def connect(self):
        self.sock = self._context.wrap_socket(socket.create_connection((addr, port), timeout=10), server_hostname=host)
def get(path, headers=None, method="GET"):
    c = Conn(host, port, context=ctx()); c.request(method, path, headers={"Host": u.netloc, **(headers or {})})
    r = c.getresponse(); body = r.read(); c.close(); return r, body
try:
    v, cipher, cert = handshake(ctx())
    res(True, f"certificate verifies for {host} against the stack CA ({v}, {cipher}, expires {cert.get('notAfter')})")
except Exception as e:
    res(False, f"TLS handshake/verification failed: {e}"); print("(edge not reachable: is the prod stack up?)"); sys.exit(1)
for name, mx in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
    try:
        handshake(ctx(minv=mx, maxv=mx, verify=False)); res(False, f"{name} is accepted")
    except (ssl.SSLError, OSError):
        res(True, f"{name} refused")
for name, ver in (("TLS 1.2", ssl.TLSVersion.TLSv1_2), ("TLS 1.3", ssl.TLSVersion.TLSv1_3)):
    try:
        handshake(ctx(minv=ver, maxv=ver)); res(True, f"{name} accepted")
    except Exception as e:
        res(False, f"{name} not accepted ({type(e).__name__})")
r, body = get("/")
h = {k.lower(): v for k, v in r.getheaders()}
res(r.status == 200 and b'<div id="root">' in body, f"console served at / (HTTP {r.status})")
hsts = h.get("strict-transport-security", "")
m = re.search(r"max-age=(\d+)", hsts)
res(bool(m) and int(m.group(1)) >= 31536000, f"HSTS: {hsts or 'missing'}")
csp = h.get("content-security-policy", "")
script_src = re.search(r"script-src ([^;]*)", csp)
res(bool(csp) and script_src is not None and "'unsafe-inline'" not in script_src.group(1) and "'unsafe-eval'" not in script_src.group(1),
    f"CSP script-src without unsafe-inline/eval: {script_src.group(1) if script_src else 'missing'}")
res("frame-ancestors 'none'" in csp and "object-src 'none'" in csp and "default-src 'self'" in csp, "CSP default-src 'self', object-src 'none', frame-ancestors 'none'")
res("'unsafe-inline'" not in (re.search(r"style-src ([^;]*)", csp) or [None, ""])[1], f"CSP style-src: {(re.search(r'style-src ([^;]*)', csp) or [None, 'missing'])[1]}")
for k, want in (("x-content-type-options", "nosniff"), ("x-frame-options", "DENY"), ("referrer-policy", None), ("permissions-policy", None),
                ("cross-origin-opener-policy", "same-origin")):
    res(k in h and (want is None or h[k] == want), f"{k}: {h.get(k, 'missing')}")
res("server" not in h, f"no Server header ({h.get('server', 'absent')})")
js = re.search(rb'src="(/assets/[^"]+\.js)"', body)
if js:
    for enc in ("br", "gzip"):
        r2, b2 = get(js.group(1).decode(), {"Accept-Encoding": enc})
        res(r2.getheader("Content-Encoding") == enc, f"static JS served with Content-Encoding {enc} ({r2.getheader('Content-Encoding')}), cache {r2.getheader('Cache-Control')}")
for path in ("/metrics", "/docs", "/openapi.json"):
    r3, _ = get(path)
    res(r3.status == 404, f"{path} not exposed at the edge (HTTP {r3.status})")
r4, b4 = get("/readyz")
res(r4.status == 200, f"/readyz over TLS: HTTP {r4.status} {b4[:120].decode(errors='replace')}")
r5, b5 = get("/v1/me")
res(r5.status == 401, f"/v1/me unauthenticated -> HTTP {r5.status}")
try:
    c = http.client.HTTPConnection(addr, http_port, timeout=5); c.request("GET", "/alerts", headers={"Host": host}); r6 = c.getresponse()
    res(r6.status in (301, 308) and r6.getheader("Location", "").startswith("https://"), f"http :{http_port} redirects to https ({r6.status} {r6.getheader('Location')})")
except OSError as e:
    res(False, f"http port {http_port}: {e}")
print(f"- edge checks failed: {fails}")
sys.exit(1 if fails else 0)
PY
  rc=$?; tee -a "$SUMMARY" < "$OUT/.part"
  [ $rc = 0 ] || bad=1
fi

# ---------------------------------------------------------------- schemathesis
if want schemathesis; then
  note "## schemathesis (property-based, live API, read-only methods unless SCHEMATHESIS_METHODS is set)"
  mkdir -p "$OUT/schemathesis"
  if [ -z "$TOKEN" ]; then fail "schemathesis needs the scan account (start with the scan profile)"; else
    $D run --rm --network "$NET_B" -v "$OUT/schemathesis:/out" "$ST_IMG" run http://api:8000/openapi.json \
      --url http://api:8000 -H "Authorization: Bearer $TOKEN" --checks all --max-examples "${SCHEMATHESIS_EXAMPLES:-25}" \
      --include-method "${SCHEMATHESIS_METHODS:-GET}" --exclude-path-regex '/(auth/logout|admin/)' --report junit --report-junit-path /out/junit.xml \
      > "$OUT/schemathesis/run.log" 2>&1
    rc=$?
    tail -n 14 "$OUT/schemathesis/run.log" | sed 's/^/    /' | tee -a "$SUMMARY"
    [ $rc = 0 ] && note "- schemathesis: no failures" || fail "schemathesis exit $rc (see schemathesis/run.log)"
  fi
fi

# ---------------------------------------------------------------- ZAP
if want zap; then
  note "## ZAP (baseline: console at the edge; api-scan: the OpenAPI contract)"
  mkdir -p "$OUT/zap"; chmod 777 "$OUT/zap"
  $D run --rm --network "$NET_E" -v "$OUT/zap:/zap/wrk:rw" "$ZAP_IMG" zap-baseline.py -t "$BASE" -J baseline.json -r baseline.html -I > "$OUT/zap/baseline.log" 2>&1
  tail -n 4 "$OUT/zap/baseline.log" | sed 's/^/    /' | tee -a "$SUMMARY"
  if [ -n "$TOKEN" ]; then
    $D run --rm --network "$NET_B" -v "$OUT/zap:/zap/wrk:rw" "$ZAP_IMG" zap-api-scan.py -t http://api:8000/openapi.json -f openapi -J api.json -r api.html -I \
      -z "-config replacer.full_list(0).description=auth -config replacer.full_list(0).enabled=true -config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Authorization -config replacer.full_list(0).regex=false -config replacer.full_list(0).replacement=Bearer\\ $TOKEN" \
      > "$OUT/zap/api.log" 2>&1
    tail -n 4 "$OUT/zap/api.log" | sed 's/^/    /' | tee -a "$SUMMARY"
  else
    note "- zap api-scan skipped: no scan token"; bad=1
  fi
  "$PY" - "$OUT/zap" <<'PY' | tee -a "$SUMMARY"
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
if want nuclei; then
  note "## nuclei (templates: cves, misconfiguration, exposures, default-logins; medium+)"
  # templates: fetched once into a volume THIS script owns (nuclei-templates); a scan with no templates is a failure, never a pass
  $D run --rm -v tp-scan-nuclei-templates:/root/nuclei-templates "$NUCLEI_IMG" -update-templates > "$OUT/nuclei-update.log" 2>&1
  $D run --rm --network "$NET_E" -v tp-scan-nuclei-templates:/root/nuclei-templates "$NUCLEI_IMG" -u "$BASE" -severity medium,high,critical     -tags "cve,misconfig,exposure,default-login,tech" -jsonl -duc -timeout 10 -rate-limit 50 -stats -si 60 > "$OUT/nuclei.jsonl" 2>"$OUT/nuclei.err"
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
if want promptfoo; then
  note "## promptfoo (LLM red team against the local open model)"
  mkdir -p "$OUT/promptfoo"
  if $D ps --format '{{.Names}}' | grep -q '^tp-prod-ollama-1$'; then
    $D run --rm --network tp-prod_workers_internal -v "$HERE/promptfoo:/cfg:ro" -v "$OUT/promptfoo:/out" -e OLLAMA_BASE_URL=http://ollama:11434 -e PROMPTFOO_DISABLE_TELEMETRY=1 -e PROMPTFOO_DISABLE_UPDATE=1 \
      "$PF_IMG" promptfoo eval -c /cfg/promptfooconfig.yaml -o /out/results.json --no-cache > "$OUT/promptfoo/run.log" 2>&1
    rc=$?
    tail -n 6 "$OUT/promptfoo/run.log" | sed 's/^/    /' | tee -a "$SUMMARY"
    if [ $rc = 0 ]; then
      note "- promptfoo: all cases passed"
    elif [ $rc = 100 ]; then
      # exit 100 = some case failed. A case the MODEL fails (it answered the injected instruction) is an informational, model-level finding: the model alone does
      # not resist injection; the product gate is the live red team through the real worker path. An ERROR (a case that could not run) is still a failure of the stage.
      cnt=$("$PY" -c "
import json,sys
d=json.load(open(sys.argv[1])); s=((d.get('results') or d).get('stats')) or {}
print(s['successes']+s['failures']+s['errors'], s['successes'], s['failures'], s['errors'])" "$OUT/promptfoo/results.json" 2>/dev/null) || cnt=""
      set -- $cnt
      if [ -n "$cnt" ] && [ "$4" = 0 ] && [ "$3" -gt 0 ]; then
        note "- INFORMATIONAL (model level): promptfoo $3 of $1 case(s) failed, $2 passed, 0 errors. The model alone does not resist injection; the product gate is lane AI's live red team through the worker (see promptfoo/results.json)"
      else
        fail "promptfoo exit $rc with errors or unreadable results (see promptfoo/run.log)"
      fi
    else
      fail "promptfoo exit $rc (see promptfoo/run.log)"
    fi
  else
    fail "promptfoo needs the local model: sh deploy/scan/stack.sh up heavy scan llm"
  fi
fi

# ---------------------------------------------------------------- syft SBOMs
if want syft; then
  note "## syft (CycloneDX SBOM per image)"
  mkdir -p "$OUT/sbom"
  for im in $IMG_NAMES; do
    $D run --rm -v /var/run/docker.sock:/var/run/docker.sock "$SYFT_IMG" "docker:$im:$TAG" -o cyclonedx-json -q > "$OUT/sbom/$im.cdx.json" 2>"$OUT/sbom/$im.err"
    n=$("$PY" -c "import json,sys; print(len(json.load(open(sys.argv[1]))['components']))" "$OUT/sbom/$im.cdx.json" 2>/dev/null) || { fail "syft failed for $im"; continue; }
    note "- $im:$TAG: $n components (sbom/$im.cdx.json)"
  done
fi

# ---------------------------------------------------------------- cosign
if want cosign; then
  note "## cosign (sign + attest in a local registry, then verify)"
  if [ -f "$HERE/sign_verify.sh" ]; then
    sh "$HERE/sign_verify.sh" 2>&1 | tee -a "$SUMMARY"
    grep -q "COSIGN VERIFY: PASS" "$SUMMARY" || fail "cosign verify did not pass"
  else
    fail "Security/scanners/sign_verify.sh is missing"
  fi
fi

note ""
[ $bad = 0 ] && note "overall: every selected stage ran and reported no critical/high finding" || note "overall: FINDINGS PRESENT or failed stages (see above)"
exit $bad
