#!/bin/sh
# Security scan (release gate 2): dependency, code, image, secret and edge checks. Every tool runs even if an earlier one
# finds something; the exit code is non-zero if ANY critical/high finding (or a failed edge check) is reported.
#
#   sh Security/security_scan.sh               # all checks; the edge check needs the prod stack running
#   SKIP="trivy tls" sh Security/security_scan.sh
#   TRIVY_IMAGES="tp-prod-api:local ..." sh Security/security_scan.sh
#   TRIVY_FLAGS=--ignore-unfixed sh Security/security_scan.sh      # CI gate: only findings that have a fix
#
#   pip-audit   Python dependencies exactly as locked (uv export --frozen, production groups)
#   npm audit   Frontend (production and full dependency trees)
#   bandit      Python sources (Backend, AI, Connectors-MCP, Security; tests, migrations, evals excluded)
#   trivy       every image built by the prod stack (OS + language packages)
#   gitleaks    the whole git history, with the repo's .gitleaks.toml
#   tls         the running Caddy endpoint: protocol versions, certificate, HSTS/CSP/security headers, compression,
#               internal endpoints not exposed
# Reports: deploy/prod/out/security/  (JSON per tool + summary.md)
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# Git Bash: use C:/... paths, which both bash and the Windows-native tools (python, uv, npm) resolve the same way
command -v cygpath >/dev/null 2>&1 && ROOT=$(cygpath -m "$ROOT")
OUT="$ROOT/deploy/prod/out/security"; mkdir -p "$OUT"
D=${DOCKER:-docker}
SKIP=${SKIP:-}
export MSYS_NO_PATHCONV=1
w() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
skip() { case " $SKIP " in *" $1 "*) return 0 ;; esac; return 1; }
PY=${PYTHON:-python}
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
SUMMARY="$OUT/summary.md"
echo "# Security scan $(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$SUMMARY"
bad=0
note() { echo "$1" | tee -a "$SUMMARY"; }

# ---------------------------------------------------------------- pip-audit
if ! skip pip; then
  note "## pip-audit (uv.lock, production dependencies)"
  (cd "$ROOT" && uv export --frozen --no-dev --no-emit-workspace --no-hashes --format requirements-txt -o "$OUT/requirements.txt" >/dev/null 2>&1)
  uvx --quiet --python 3.11 pip-audit==2.9.0 -r "$OUT/requirements.txt" --no-deps --disable-pip --format json -o "$OUT/pip-audit.json" >/dev/null 2>"$OUT/pip-audit.err"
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
fi

# ---------------------------------------------------------------- npm audit
if ! skip npm; then
  note "## npm audit (Frontend)"
  (cd "$ROOT/Frontend" && npm audit --omit=dev --json > "$OUT/npm-audit-prod.json" 2>/dev/null; npm audit --json > "$OUT/npm-audit-all.json" 2>/dev/null)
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
if ! skip bandit; then
  note "## bandit (Backend, AI, Connectors-MCP, Security)"
  (cd "$ROOT" && uvx --quiet --python 3.11 bandit==1.8.6 -r Backend AI Connectors-MCP Security -x '*/tests/*,*/node_modules/*,*/migrations/*,*/evals/*' -f json -o "$OUT/bandit.json" -q >/dev/null 2>&1)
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

# ---------------------------------------------------------------- trivy
if ! skip trivy; then
  note "## trivy (images built by the prod stack; HIGH and CRITICAL)"
  IMAGES=${TRIVY_IMAGES:-"tp-prod-api:local tp-prod-worker:local tp-prod-web:local tp-prod-egress:local tp-prod-postgres:local tp-prod-backup:local tp-prod-pdf:local"}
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
    $D run --rm -v /var/run/docker.sock:/var/run/docker.sock -v tp-trivy-cache:/root/.cache/ ghcr.io/aquasecurity/trivy:0.64.1 \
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

# ---------------------------------------------------------------- gitleaks
if ! skip gitleaks; then
  note "## gitleaks (full git history, .gitleaks.toml)"
  $D run --rm -v "$(w "$ROOT"):/repo:ro" -v "$(w "$OUT"):/out" -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    ghcr.io/gitleaks/gitleaks:v8.27.2 git /repo --config /repo/.gitleaks.toml --redact --no-banner \
    --report-format json --report-path /out/gitleaks.json > "$OUT/gitleaks.log" 2>&1
  rc=$?
  commits=$(grep -o '[0-9]* commits scanned' "$OUT/gitleaks.log" | head -1)
  if [ $rc = 0 ]; then note "- no leaks found ($commits)"; else note "- LEAKS FOUND or error (exit $rc, $commits): see gitleaks.json (secrets redacted)"; bad=1
    "$PY" -c "import json;[print(f\"  - {f['RuleID']} {f['File']}:{f['StartLine']} commit {f['Commit'][:10]}\") for f in json.load(open('$OUT/gitleaks.json'))]" 2>/dev/null | tee -a "$SUMMARY"; fi
fi

# ---------------------------------------------------------------- TLS / headers on the running edge
if ! skip tls; then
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

note ""
note "overall: $([ $bad = 0 ] && echo 'no critical/high findings' || echo 'FINDINGS PRESENT (see above)')"
exit $bad
