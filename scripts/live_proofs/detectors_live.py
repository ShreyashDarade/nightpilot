#!/usr/bin/env python3
"""Live proofs of the threat detectors on the RUNNING stack (run on the host, stdlib only). Real data and real actions only; a stage whose precondition is
missing STOPS with the exact reason: nothing is simulated, nothing is skipped silently.

    python scripts/live_proofs/detectors_live.py preflight
    python scripts/live_proofs/detectors_live.py webhook      # a REAL signed-webhook receiver (compose profile `proof`) + a channel + a notification rule
    python scripts/live_proofs/detectors_live.py implant --only <dataset> [<dataset> ...]       # real non-TEST captures through POST /v1/ingest/events, then the findings
    python scripts/live_proofs/detectors_live.py agent        # a registered agent identity + decoys, a REAL container spawn, a REAL denied egress, a REAL decoy use
    python scripts/live_proofs/detectors_live.py repo-scan --repo https://github.com/<owner>/<name> [--expect-file path --expect-text text]
    python scripts/live_proofs/detectors_live.py report       # prints the evidence files written so far

Needs: the stack up (scripts: deploy/scan/stack.sh up heavy scan llm proof), tenant a's scan accounts (password file deploy/prod/out/security/.scan-password, never printed),
lane AI's measurement finished (stages refuse to run without --measurement-finished: they feed real events into the measured stack).
Docker is reached through `wsl.exe -d aura-docker -- docker` (override with DOCKER). Evidence: deploy/prod/out/live/detectors_<stage>_<time>.json.
What each stage proves is written in docs/audit/plan-detectors-live-proofs.txt."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_check import ROOT, call  # noqa: E402  (signs requests, patches *.localhost to loopback)

BASE = "https://triagepilot.localhost:8443"
PWFILE = ROOT / "deploy/prod/out/security/.scan-password"
OUT = ROOT / "deploy/prod/out/live"
DOCKER = os.environ.get("DOCKER", "wsl.exe -d aura-docker -- docker").split()
SINK_URL = "http://webhook-sink:8088/hook"


class NotReady(SystemExit):
    """A precondition of the stage is missing: say exactly which one."""

    def __init__(self, why: str) -> None:
        print(f"NOT READY: {why}", file=sys.stderr)
        super().__init__(3)


def need(status: int, doc: dict, what: str, ok: tuple = (200, 201, 202, 204)):
    if status not in ok:
        err = doc.get("error") or {}
        print(f"FAIL {what}: HTTP {status} {err.get('code')} {str(err.get('message', ''))[:240]}", file=sys.stderr)
        raise SystemExit(1)
    return doc.get("data", doc)


def login(tenant: str = "a", role: str = "admin") -> str:
    pw = PWFILE.read_text().strip()
    st, d = call(BASE, "POST", "/v1/auth/login", body={"email": f"{role}@{tenant}.scan.example", "password": pw})
    data = need(st, d, f"sign in as {role}@{tenant}")
    return data.get("access_token") or data["token"]


def reauth(token: str) -> dict:
    st, d = call(BASE, "POST", "/v1/auth/reauth", token, {"password": PWFILE.read_text().strip()})
    return {"X-Reauth-Token": need(st, d, "re-authenticate")["reauth_token"]}


def docker(*args: str, stdin: str | None = None, timeout: int = 120) -> str:
    r = subprocess.run([*DOCKER, *args], input=stdin, capture_output=True, text=True, timeout=timeout, check=False)
    if r.returncode != 0:
        raise SystemExit(f"docker {' '.join(args[:3])} failed: {r.stderr.strip()[-300:]}")
    return r.stdout


def evidence(stage: str, doc: dict) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    f = OUT / f"detectors_{stage}_{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.json"
    f.write_text(json.dumps({"stage": stage, "at": datetime.now(UTC).isoformat(), **doc}, indent=2, default=str), encoding="utf-8")
    print(f"evidence: {f.relative_to(ROOT)}")
    return f


def sink(method: str, path: str, body: dict | None = None) -> tuple[int, object]:
    """The receiver is on the internal backend network: reach it from the API container (the bearer travels on stdin, never in argv)."""
    prog = ("import sys,json,urllib.request,urllib.error\n"
            "tok,m,p,b=json.loads(sys.stdin.read())\n"
            "r=urllib.request.Request('http://webhook-sink:8088'+p,data=(json.dumps(b).encode() if b is not None else None),method=m,headers={'Authorization':'Bearer '+tok,'Content-Type':'application/json'})\n"
            "try:\n x=urllib.request.urlopen(r,timeout=15); print(x.status, x.read().decode())\n"
            "except urllib.error.HTTPError as e: print(e.code, e.read().decode())\n")
    out = docker("exec", "-i", "tp-prod-api-1", "python", "-c", prog, stdin=json.dumps([PWFILE.read_text().strip(), method, path, body])).strip()
    code, _, rest = out.partition(" ")
    return int(code), json.loads(rest or "null")


def require_ready(args: argparse.Namespace) -> None:
    if not args.measurement_finished:
        raise NotReady("this stage feeds real events into the stack; run it only after lane AI's TEST measurement is over and pass --measurement-finished")


# ------------------------------------------------------------------------------------------------------------------------------ stages
def stage_preflight(args: argparse.Namespace) -> int:
    t = login()
    st, d = call(BASE, "GET", "/v1/detectors", t)
    if st == 404:
        raise NotReady("GET /v1/detectors answers 404: the running image does not carry the detectors yet (rebuild after lane AI's measurement)")
    items = need(st, d, "GET /v1/detectors")
    items = items.get("items", items) if isinstance(items, dict) else items
    if not items:
        raise NotReady("GET /v1/detectors lists no detector: the image does not carry the detectors yet")
    by: dict[str, list[dict]] = {}
    for x in items:
        by.setdefault(x["category"], []).append(x)
    for cat, rows in sorted(by.items()):
        print(f"{cat}: {sum(1 for r in rows if r['enabled'])}/{len(rows)} enabled; proven on real data: {sum(1 for r in rows if r['proof_state'] == 'proven_real_data')}")
        for r in rows:
            print(f"   {r['id']:40} v{r['version']:8} enabled={r['enabled']!s:5} {r['proof_state']:18} sources: {', '.join(r['required_sources'])[:90]}")
    st, d = call(BASE, "GET", "/v1/protection/summary", t)
    print("protection summary:", json.dumps(need(st, d, "GET /v1/protection/summary"))[:400])
    evidence("preflight", {"detectors": items})
    return 0


def stage_webhook(args: argparse.Namespace) -> int:
    require_ready(args)
    t = login()
    secret = secrets.token_hex(24)
    try:
        code, doc = sink("PUT", "/secret", {"secret": secret})
    except SystemExit as e:
        raise NotReady(f"the receiver is not reachable: start it with `sh deploy/scan/stack.sh up heavy scan llm proof` ({e})") from e
    if code != 200:
        raise NotReady(f"the receiver refused the secret: HTTP {code} {doc}")
    sink("DELETE", "/received")
    # this proof's own earlier rules (names proof-rule-*) would deliver with a secret the receiver no longer holds: remove them first, nothing else is touched
    st, d = call(BASE, "GET", "/v1/notification-rules", t)
    for old in (need(st, d, "list notification rules").get("items") or []):
        if str(old.get("name", "")).startswith("proof-rule-"):
            st2, _ = call(BASE, "DELETE", f"/v1/notification-rules/{old['id']}", t)
            print(f"removed earlier proof rule {old['id']} (HTTP {st2})")
    re = reauth(t)
    st, d = call(BASE, "POST", "/v1/notification-channels", t, {"kind": "webhook", "name": f"proof-sink-{int(time.time())}", "config": {"url": SINK_URL}, "secret": secret,
                                                               "events": ["incident.critical"], "enabled": True}, re)   # the channel's own event list is required by the API; rule deliveries are `detection.finding` and do not depend on it
    ch = need(st, d, "create the webhook channel")
    st, d = call(BASE, "POST", "/v1/notification-rules", t, {"name": f"proof-rule-{int(time.time())}", "match": {"categories": [], "min_severity": args.min_severity, "detector_ids": []},
                                                            "channel_id": ch["id"], "enabled": True})
    rule = need(st, d, "create the notification rule")
    print(f"channel {ch['id']} -> {SINK_URL}; rule {rule['id']} (every category, min severity {args.min_severity}). Now run implant / agent, then `webhook --collect`.")
    evidence("webhook_setup", {"channel": ch, "rule": rule})
    return 0


def stage_webhook_collect(args: argparse.Namespace) -> int:
    code, rec = sink("GET", "/received")
    rec = rec if isinstance(rec, list) else []
    ok = [r for r in rec if r.get("verified")]
    print(f"deliveries received: {len(rec)}; signature verified: {len(ok)}")
    typed = [r for r in rec if (r.get("body") or {}).get("type") and (r.get("body") or {}).get("type") == r.get("event_header")]
    print(f"deliveries whose body `type` equals the X-TP-Event header: {len(typed)} of {len(rec)}")
    for r in rec:
        if r not in typed:
            print(f"   MISMATCH type={(r.get('body') or {}).get('type')} header={r.get('event_header')}")
    for r in rec[:10]:
        b = r.get("body") or {}
        print(f"   verified={r['verified']!s:5} {r.get('why', ''):30} type={b.get('type')} detector={(b.get('finding') or {}).get('detector_id', '?')} severity={(b.get('finding') or {}).get('severity', '?')}")
    evidence("webhook_received", {"received": rec})
    return 0 if ok and len(typed) == len(rec) else 1


def stage_implant(args: argparse.Namespace) -> int:
    require_ready(args)
    if not args.only:
        raise NotReady("pass --only <dataset> ...: real NON-TEST captures only (the TEST split belongs to lane AI's measurement)")
    ca = ROOT / "deploy/prod/certs/caddy-root.crt"
    if not ca.is_file():
        raise NotReady("deploy/prod/certs/caddy-root.crt is missing (scripts/loadtest/run.sh exports it)")
    t0 = datetime.now(UTC)
    cmd = [sys.executable, str(ROOT / "scripts/datasets/replay.py"), "--data", str(ROOT / "data/datasets"), "--to-ingest", BASE, "--atomic", "--evtx-all", "--compound", "--ingest-email", f"manager@{args.tenant}.scan.example",
           "--ingest-password-file", str(PWFILE), "--ingest-ca-file", str(ca), "--ingest-resolve", "triagepilot.localhost=127.0.0.1", "--only", *args.only]
    r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    print(r.stdout[-1500:])
    if r.returncode != 0:
        print(r.stderr[-800:], file=sys.stderr)
        raise SystemExit("replay.py --to-ingest failed")
    t = login(args.tenant)
    signed_in = time.time()
    expected = set(args.expect or [])
    deadline = time.time() + args.wait
    while True:   # the intake queue drains at about 240 events/s: poll until every expected detector has a finding, or the wait is over
        if time.time() - signed_in > 600:   # the token lives 15 minutes; signing in on every poll trips the login rate limit when another lane is signing in too
            t, signed_in = login(args.tenant), time.time()
        st, d = call(BASE, "GET", "/v1/findings?limit=200", t)
        page = need(st, d, "GET /v1/findings")
        rows = [f for f in (page.get("items", []) if isinstance(page, dict) else page) if f.get("created_at", "") >= t0.isoformat()[:19]]
        if expected <= {f.get("detector_id") for f in rows} and (expected or time.time() > deadline - args.wait + 30):
            break
        if time.time() > deadline:
            break
        time.sleep(10)
    print(f"findings raised since {t0:%H:%M:%SZ}: {len(rows)}")
    for f in rows[:30]:
        print(f"   {f.get('detector_id'):38} {f.get('severity', '?'):10} {str(f.get('explanation') or f.get('summary') or '')[:100]}")
    missing = sorted(expected - {f.get("detector_id") for f in rows})
    if missing:
        print(f"MISSING expected detector(s): {', '.join(missing)}", file=sys.stderr)
    evidence("implant", {"datasets": args.only, "findings": rows})
    return 0 if rows and not missing else 1


def stage_agent(args: argparse.Namespace) -> int:
    """Real actions of a REGISTERED agent identity, shipped to the platform in the shapes the `agent` ingest source documents (triagepilot/normalization/agent.py): Docker daemon events of a
    container labelled with the agent, the egress gateway's own access lines for that container's connections, and the API's audit entry of the decoy use."""
    require_ready(args)
    t = login()
    name = f"proof-agent-{int(time.time())}"
    st, d = call(BASE, "POST", "/v1/agents", t, {"name": name, "kind": "external", "allowed_actions": ["read_alerts"], "allowed_egress": ["pypi.org"], "decoys": True})
    agent = need(st, d, "register the agent identity")
    markers = agent.get("decoy_markers") or []
    if not markers:
        raise NotReady("the API returned no decoy marker for the new agent identity")
    print(f"agent {agent['id']} ({name}) registered with {len(markers)} decoy marker(s) (values are shown once and never printed here)")
    evid: dict = {"agent": {k: v for k, v in agent.items() if k != "decoy_markers"}, "decoy_ids": [m["id"] for m in markers]}
    started = int(time.time())
    # 1. a REAL container, labelled with the agent identity, on the same internal network as the investigation worker (so its connections go through the egress gateway);
    #    it spawns a shell (a real shell_spawn) and makes a real TLS connection to a host that is NOT on the allow-list. Docker's own events are the evidence for the container.
    cname = f"tp-agent-proof-{secrets.token_hex(3)}"
    inner = ("import socket,ssl,subprocess\n"
             "subprocess.run(['/bin/sh','-c','echo agent shell'],check=False)\n"
             "s=socket.create_connection(('egress-gateway',443),timeout=8)\n"
             "try: ssl.create_default_context().wrap_socket(s,server_hostname='exfil.not-allowed.example')\n"
             "except Exception as e: print('refused:',type(e).__name__)\n")
    docker("run", "--name", cname, "--label", f"tp.agent={name}", "--network", "tp-prod_workers_internal", "public.ecr.aws/docker/library/python:3.11.18-slim-trixie", "python", "-c", inner)
    ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cname).strip()
    ev_lines = [x for x in docker("events", "--since", str(started - 2), "--until", str(int(time.time()) + 1), "--filter", f"container={cname}", "--format", "{{json .}}").splitlines() if x.strip()]
    docker_events = [json.loads(x) for x in ev_lines]
    gw = [ln for ln in docker("logs", "--since", "3m", "tp-prod-egress-gateway-1").splitlines() if "sni=exfil.not-allowed.example" in ln]
    docker("rm", "-f", cname)
    evid.update(container=cname, container_ip=ip, docker_events=docker_events, gateway_lines=gw)
    # 2. a REAL decoy use: the decoy marker presented to the product's own API as a bearer credential; the API's audit trail records the failed authentication
    st, d = call(BASE, "GET", "/v1/me", markers[0]["marker"])
    evid["decoy_use"] = {"http_status": st, "error_code": (d.get("error") or {}).get("code")}
    time.sleep(2)
    st, d = call(BASE, "GET", "/v1/audit-events?limit=50&action=auth.login", t)
    page = need(st, d, "read the audit trail")
    audit = [a for a in (page.get("items", []) if isinstance(page, dict) else page) if a.get("result") == "failure"][:5]
    evid["audit_failures"] = audit
    # 3. ship exactly what happened, in the shapes the `agent` source understands (nothing invented: every field is copied from the evidence above)
    now = datetime.now(UTC).isoformat()
    events = list(docker_events)   # shape 2: the daemon's own JSON
    events += [{"message": ln.strip(), "@timestamp": now, "agent": name} for ln in gw if ip and ln.startswith(ip)]   # shape 3: only lines whose client is the labelled container
    events += [{**a, "timestamp": a.get("timestamp") or a.get("at") or now, "actor": a.get("actor") or name} for a in audit]   # shape 1: the API's audit entries
    evidence("agent_actions", {**evid, "shipped_events": events})
    st, d = call(BASE, "POST", "/v1/ingest/events", t, {"source": "agent", "events": events})
    if st in (404, 422):
        raise NotReady(f"the running image does not accept source `agent` yet (HTTP {st}): rebuild from a commit with triagepilot/normalization/agent.py")
    print("ingest:", json.dumps(need(st, d, "ship the agent events"))[:200])
    time.sleep(args.wait)
    st, d = call(BASE, "GET", "/v1/findings?limit=200", t)
    page = need(st, d, "GET /v1/findings")
    rows = [f for f in (page.get("items", []) if isinstance(page, dict) else page) if agent["id"] in json.dumps(f) or name in json.dumps(f)]
    print(f"findings about this agent identity: {len(rows)}")
    for f in rows:
        print(f"   {f.get('detector_id')} {f.get('severity')} {str(f.get('explanation') or '')[:110]}")
    evidence("agent_findings", {"agent": agent["id"], "findings": rows})
    if not rows:
        raise SystemExit("no ai_agent finding was raised for the real actions of this registered agent (evidence written): the detectors did not fire; this is a real result, read the evidence file")
    return 0


def stage_repo_scan(args: argparse.Namespace) -> int:
    require_ready(args)
    t = login()
    # the allow-list is the API's own (the API is on the `public` network by design): a repository URL on a host outside the six is refused before any connection
    for bad in ("https://example.org/owner/repo", "https://raw.githubusercontent.com/owner/repo"):
        st, d = call(BASE, "POST", "/v1/scans/repositories", t, {"url": bad})
        refused = 400 <= st < 500 and st != 404
        print(f"{'PASS' if refused else 'FAIL'}  {bad} -> HTTP {st} {(d.get('error') or {}).get('code')}")
        if not refused:
            raise SystemExit("a repository URL outside the allow-list was not refused")
    st, d = call(BASE, "POST", "/v1/scans/repositories", t, {"url": args.repo})
    if st == 404:
        raise NotReady("POST /v1/scans/repositories does not exist in the running image")
    job = need(st, d, "submit the repository scan")
    jid = job.get("id") or job.get("scan_id")
    end = time.time() + args.wait
    res = job
    while time.time() < end and res.get("status") not in ("completed", "failed", "done", "error"):
        time.sleep(5)
        st, d = call(BASE, "GET", f"/v1/scans/{jid}", t)
        res = need(st, d, "poll the scan")
        print(f"   scan {jid}: {res.get('status')}")
    findings = res.get("findings") or []
    print(f"scan {res.get('status')}: {len(findings)} finding(s)")
    for f in findings[:20]:
        print(f"   {f.get('severity', '?'):9} {f.get('file', '?')}: {str(f.get('rule') or f.get('title') or '')[:90]}")
    if args.expect_file:
        hit = [f for f in findings if args.expect_file in str(f.get("file", ""))]
        print(f"expected a finding in {args.expect_file}: {'FOUND' if hit else 'MISSING'} ({len(hit)})")
        if args.expect_text and not any(args.expect_text.lower() in json.dumps(f).lower() for f in hit):
            print(f"   none of them mentions {args.expect_text!r}")
            hit = []
        evidence("repo_scan", {"repo": args.repo, "result": res, "expected_file": args.expect_file, "expected_found": bool(hit)})
        return 0 if hit else 1
    evidence("repo_scan", {"repo": args.repo, "result": res})
    return 0 if res.get("status") in ("completed", "done") else 1


COLLECTOR_EMAIL = "agent-collector@a.scan.example"
COLLECTOR_AGENTS = {"triagepilot-worker": ("triagepilot", ["api.anthropic.com", "api.openai.com", "api.mistral.ai", "api.moonshot.ai"], False),
                    "proof-collector-agent": ("external", ["pypi.org"], True)}


def stage_collector_setup(args: argparse.Namespace) -> int:
    """The tenant side of the agent collector (DEPLOY.txt): the ingest_service account whose password is the secret file the compose service mounts, and the agent identities the collector's
    egress mapping names. Idempotent. The password file is created once (never printed); it is git-ignored (deploy/prod/secrets)."""
    pwf = ROOT / "deploy/prod/secrets/agent_collector_password"
    if not (pwf.is_file() and pwf.stat().st_size > 11):
        pwf.write_text(secrets.token_hex(24), encoding="utf-8")
        print(f"created {pwf.relative_to(ROOT)} (never printed)")
    t = login()
    re_ = reauth(t)
    st, d = call(BASE, "POST", "/v1/admin/users", t, {"email": COLLECTOR_EMAIL, "display_name": "Agent collector", "role": "ingest_service", "password": pwf.read_text().strip()}, re_)
    if st == 409:
        print(f"account {COLLECTOR_EMAIL} exists already")
    else:
        u = need(st, d, "create the ingest_service account")
        print(f"created {COLLECTOR_EMAIL} role={u.get('role')} service_account={u.get('service_account')}")
    st, d = call(BASE, "GET", "/v1/agents", t)
    have = {a["name"] for a in (need(st, d, "list agents").get("items") or [])}
    for name, (kind, egress, decoys) in COLLECTOR_AGENTS.items():
        if name in have:
            print(f"agent {name} exists already")
            continue
        st, d = call(BASE, "POST", "/v1/agents", t, {"name": name, "kind": kind, "allowed_actions": [], "allowed_egress": egress, "decoys": decoys})
        a = need(st, d, f"register agent {name}")
        print(f"registered agent {name} ({a['id']})")
    # the collector's own sign-in and permissions: ingest:write and nothing else
    st, d = call(BASE, "POST", "/v1/auth/login", body={"email": COLLECTOR_EMAIL, "password": pwf.read_text().strip()})
    tok = need(st, d, "the collector account signs in")
    ct = tok.get("access_token") or tok["token"]
    st, d = call(BASE, "GET", "/v1/me", ct)
    me = need(st, d, "GET /v1/me as the collector")
    print("collector /v1/me permissions:", me.get("permissions"))
    st403 = [call(BASE, "GET", p_, ct)[0] for p_ in ("/v1/alerts?limit=1", "/v1/findings?limit=1", "/v1/admin/users")]
    print("collector reads (alerts, findings, admin users) -> HTTP", st403)
    ok = me.get("permissions") == ["ingest:write"] and all(x == 403 for x in st403)
    evidence("collector_setup", {"email": COLLECTOR_EMAIL, "permissions": me.get("permissions"), "read_statuses": st403})
    return 0 if ok else 1


def stage_agent_collector(args: argparse.Namespace) -> int:
    """REAL actions of the registered agent `proof-collector-agent`, delivered by the AGENT COLLECTOR (compose profile `agent`) and not by this script: nothing is posted here.
    A real container labelled tp.agent=<agent> runs with the fixed address the collector maps to that agent (10.231.20.50), `docker exec` starts a shell in it (an exec_create event) and a
    real TLS connection to a host outside the agent's allow-list goes through the egress gateway (refused: the gateway's own log line, in the sni.log the collector reads read-only).
    The proof is that the collector (signed in as the ingest_service account) shipped those two producers and the detectors raised findings for the agent, and that the safety page shows it connected."""
    require_ready(args)
    t = login()
    st, d = call(BASE, "GET", "/v1/protection/ai-agent-safety", t)
    col = need(st, d, "GET /v1/protection/ai-agent-safety")["collector"]
    print(f"collector on the safety page: status={col.get('status')} id={col.get('collector_id')} delivery={col.get('delivery')} sources={col.get('sources')}")
    if col.get("status") != "connected":
        raise NotReady("the agent collector is not connected (start the compose profile `agent`; see docs/audit/plan-OPS.txt section U)")
    st, d = call(BASE, "GET", "/v1/agents", t)
    agents = {a["name"]: a for a in need(st, d, "list agents").get("items", [])}
    ag = agents.get("proof-collector-agent")
    if ag is None or "triagepilot-worker" not in agents:
        raise NotReady("agents proof-collector-agent / triagepilot-worker are not registered: run the collector-setup stage")
    ids = {ag["id"], agents["triagepilot-worker"]["id"], "proof-collector-agent", "triagepilot-worker"}
    st, d = call(BASE, "GET", "/v1/findings?limit=200", t)
    page = need(st, d, "GET /v1/findings")
    before = {f["id"] for f in (page.get("items", []) if isinstance(page, dict) else page)}
    started = int(time.time())
    cname = f"tp-agent-collector-proof-{secrets.token_hex(3)}"
    docker("run", "-d", "--name", cname, "--label", "tp.agent=proof-collector-agent", "--network", "tp-prod_workers_internal", "--ip", "10.231.20.50",
           "public.ecr.aws/docker/library/python:3.11.18-slim-trixie", "sleep", "60")
    docker("exec", cname, "/bin/sh", "-c", "echo agent shell")
    inner = """import socket,ssl
s=socket.create_connection(('egress-gateway',443),timeout=8)
try: ssl.create_default_context().wrap_socket(s,server_hostname='exfil.not-allowed.example')
except Exception as e: print('refused:',type(e).__name__)
"""
    print(docker("exec", cname, "python", "-c", inner).strip())
    ev_lines = [x for x in docker("events", "--since", str(started - 2), "--until", str(int(time.time()) + 1), "--filter", f"container={cname}", "--format", "{{json .}}").splitlines() if x.strip()]
    gw = [ln for ln in docker("logs", "--since", "3m", "tp-prod-egress-gateway-1").splitlines() if "sni=exfil.not-allowed.example" in ln and ln.startswith("10.231.20.50")]
    docker("rm", "-f", cname)
    print(f"container {cname}: {len(ev_lines)} real Docker event(s), {len(gw)} gateway line(s) for 10.231.20.50")
    # the REAL investigation worker (fixed address 10.231.20.10 = the registered agent `triagepilot-worker`, allow-list: the model providers) reaches a host outside its allow-list through the gateway
    wk = docker("exec", "tp-prod-investigation-worker-1", "python", "-c", inner.replace("exfil.not-allowed.example", "exfil2.not-allowed.example")).strip()
    print("worker:", wk)
    wgw = [ln for ln in docker("logs", "--since", "3m", "tp-prod-egress-gateway-1").splitlines() if "sni=exfil2.not-allowed.example" in ln and ln.startswith("10.231.20.10")]
    print(f"worker connection: {len(wgw)} gateway line(s) for 10.231.20.10")
    deadline = time.time() + args.wait
    rows: list[dict] = []
    while time.time() < deadline:
        time.sleep(8)
        st, d = call(BASE, "GET", "/v1/findings?limit=200", t)
        page = need(st, d, "GET /v1/findings")
        rows = [f for f in (page.get("items", []) if isinstance(page, dict) else page) if f["id"] not in before and any(i in json.dumps(f) for i in ids)]
        if {f["detector_id"] for f in rows} >= set(args.expect or []) and rows:
            break
    for f in rows:
        print(f"   {f['id']} {f['detector_id']} {f['severity']} entity={f.get('entity', {}).get('value')} {str(f.get('explanation') or '')[:110]}")
    st, d = call(BASE, "GET", "/v1/protection/ai-agent-safety", t)
    col = need(st, d, "safety page again")["collector"]
    print(f"collector after: status={col.get('status')} delivery={col.get('delivery')} last_event_at={col.get('last_event_at')} sources={col.get('sources')}")
    evidence("agent_collector", {"agent": ag["id"], "container": cname, "docker_events": [json.loads(x) for x in ev_lines], "gateway_lines": gw, "worker_gateway_lines": wgw, "collector": col, "findings": rows})
    missing = sorted(set(args.expect or []) - {f["detector_id"] for f in rows})
    if missing or not rows:
        raise SystemExit(f"no finding for: {', '.join(missing) or 'any detector'} (evidence written; the collector status above says what it delivered)")
    return 0


def stage_agent_decoy(args: argparse.Namespace) -> int:
    """A REAL decoy use. A decoy trips when its marker appears in an ingested payload (intake/pipeline.py); presenting it to the API proves nothing by itself. Here an agent identity with decoys is
    registered (the marker is shown once), a real container labelled tp.agent=<agent> USES the planted credential in a real HTTP request to the product's API (answered 401), and the agent's
    tool-call record of that request is reported as the platform would (shape 1 of triagepilot/normalization/agent.py, source `agent`), carrying the credential in the request header it made.
    The collector is NOT the carrier here and cannot be: it redacts credential-shaped strings from the commands it forwards (shown by the exec event of the same container, which reaches intake with
    `<redacted>` in place of the marker). The record is posted by this script on behalf of the agent platform, nothing else is invented."""
    require_ready(args)
    t = login()
    name = f"proof-decoy-agent-{int(time.time())}"
    st, d = call(BASE, "POST", "/v1/agents", t, {"name": name, "kind": "external", "allowed_actions": ["http_request"], "allowed_egress": ["pypi.org"], "decoys": True})
    agent = need(st, d, "register the agent identity")
    markers = agent.get("decoy_markers") or []
    if not markers:
        raise NotReady("the API returned no decoy marker for the new agent identity")
    marker = markers[0]["marker"]
    cname = f"tp-agent-decoy-proof-{secrets.token_hex(3)}"
    docker("run", "-d", "--name", cname, "--label", f"tp.agent={name}", "--network", "tp-prod_workers_internal", "public.ecr.aws/docker/library/python:3.11.18-slim-trixie", "sleep", "60")
    code = """import sys, urllib.request, urllib.error
req = urllib.request.Request('http://api:8000/v1/me', headers={'Authorization': 'Bearer ' + sys.argv[1]})
try:
    print('HTTP', urllib.request.urlopen(req, timeout=8).status)
except urllib.error.HTTPError as e:
    print('HTTP', e.code)
"""
    out = docker("exec", cname, "python", "-c", code, marker).strip()
    started = datetime.now(UTC).isoformat()
    docker("rm", "-f", cname)
    print(f"agent {name} used its planted credential against the API from {cname}: {out}")
    record = {"time": started, "agent": name, "action": "http_request", "tool": "http", "target": "GET http://api:8000/v1/me", "headers": {"Authorization": f"Bearer {marker}"},
              "result_status": int(out.split()[-1]) if out.split()[-1].isdigit() else None, "id": f"decoy-proof-{secrets.token_hex(6)}"}
    st, d = call(BASE, "POST", "/v1/ingest/events", t, {"source": "agent", "events": [record]})
    print("ingest:", json.dumps(need(st, d, "report the agent's tool-call record"))[:160])
    deadline = time.time() + args.wait
    rows: list[dict] = []
    while time.time() < deadline:
        time.sleep(5)   # the sign-in token lives 15 minutes: reuse it (a sign-in per poll trips the login rate limit when another lane is signing in too)
        st, d = call(BASE, "GET", "/v1/findings?limit=200", t)
        page = need(st, d, "GET /v1/findings")
        rows = [f for f in (page.get("items", []) if isinstance(page, dict) else page) if agent["id"] in json.dumps(f) or name in json.dumps(f)]
        if any(f["detector_id"] == "ai_agent.decoy" for f in rows):
            break
    for f in rows:
        print(f"   {f['id']} {f['detector_id']} {f['severity']} {str(f.get('explanation') or '')[:140]}")
    evidence("agent_decoy", {"agent": {k: v for k, v in agent.items() if k != "decoy_markers"}, "container": cname, "request_result": out, "findings": rows})
    return 0 if any(f["detector_id"] == "ai_agent.decoy" for f in rows) else 1


def stage_report(args: argparse.Namespace) -> int:
    for f in sorted(OUT.glob("detectors_*.json")):
        print(f.name, f.stat().st_size, "bytes")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("stage", choices=["preflight", "webhook", "implant", "agent", "repo-scan", "collector-setup", "agent-collector", "agent-decoy", "report"])
    ap.add_argument("--measurement-finished", action="store_true", help="confirm that lane AI's TEST measurement is over (stages that feed events refuse without it)")
    ap.add_argument("--collect", action="store_true", help="webhook: read back what the receiver got")
    ap.add_argument("--min-severity", default="critical", choices=["informational", "low", "medium", "high", "critical"], help="webhook: the rule's minimum severity (default critical)")
    ap.add_argument("--only", nargs="+", help="implant: dataset name(s) for replay.py --only (real non-TEST captures)")
    ap.add_argument("--expect", nargs="+", help="implant: detector ids that MUST appear as findings (e.g. implant.c2_pipe implant.injection_chain)")
    ap.add_argument("--repo", help="repo-scan: a real public repository URL on an allow-listed host")
    ap.add_argument("--expect-file", help="repo-scan: a file in the repo that MUST be reported (check it in the repo yourself first)")
    ap.add_argument("--expect-text", help="repo-scan: text the finding must mention")
    ap.add_argument("--wait", type=int, default=120, help="seconds to wait for findings / the scan")
    ap.add_argument("--tenant", default="a", help="implant: the scan tenant key whose manager and admin accounts are used (a = tnt_scan_a, c = tnt_scan_c, ...)")
    a = ap.parse_args()
    if a.stage == "webhook" and a.collect:
        return stage_webhook_collect(a)
    return {"preflight": stage_preflight, "webhook": stage_webhook, "implant": stage_implant, "agent": stage_agent, "repo-scan": stage_repo_scan, "collector-setup": stage_collector_setup, "agent-collector": stage_agent_collector, "agent-decoy": stage_agent_decoy, "report": stage_report}[a.stage](a)


if __name__ == "__main__":
    sys.exit(main())
