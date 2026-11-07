#!/usr/bin/env python3
"""F8 live proof against the RUNNING stack: an approved response action runs as Wazuh active response on a REAL agent, is reported executed only when the manager's own alert confirms it, can be
released (undo) through the same approval gate, and is never sent twice. Real HTTPS, the product's own API, local scan accounts (tenant a), no secret ever printed.

Stages (each is a separate command so lane OPS can capture the agent side around it; state is kept in deploy/prod/out/live/f8_state.json, which holds ids only):

    python scripts/live_proofs/f8_response_proof.py prepare    # connector, case, proposal, the refusals before approval, approval: STOPS before anything is sent
    python scripts/live_proofs/f8_response_proof.py execute    # POST execute (idempotency key K1), wait for the confirmed 'executed', then replays of K1 and of a new key
    python scripts/live_proofs/f8_response_proof.py release    # release_host (parent = the isolation): propose, approve (another person), execute, wait for 'executed' and the parent's release record
    python scripts/live_proofs/f8_response_proof.py refuse     # with the manager STOPPED by lane OPS: execute is refused (503), nothing sent, the action stays approved
    python scripts/live_proofs/f8_response_proof.py recover    # manager back: the SAME approved action executes, is confirmed; then it is released again

Every stage appends what it saw (HTTP status, error code, action status, result fields: never credentials) to deploy/prod/out/live/f8_proof_<date>.json. Exit code 0 only if the stage's
assertions held. The TLS certificate of the console is Caddy's local CA, so verification is off for THAT hop (a local-stack tool, not for a remote target); the manager hop is verified by
the connector's pinned CA (ca_pem) with host name verification on.
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file() and (p / "uv.lock").is_file())
OUT = ROOT / "deploy/prod/out/live"
STATE = OUT / "f8_state.json"
CTX = ssl._create_unverified_context()
_real_gai = socket.getaddrinfo
TARGET = "tp-lab-agent"  # the host name host_agent_ids maps to agent 001
CONNECTOR_NAME = "f8-proof wazuh_response"


def _gai(host, *args, **kw):  # *.localhost is loopback (RFC 6761); Windows' resolver does not know it
    return _real_gai("127.0.0.1" if str(host).endswith(".localhost") else host, *args, **kw)


socket.getaddrinfo = _gai
LOG: list[dict] = []
BASE = "https://triagepilot.localhost:8443"


def call(method: str, path: str, token: str | None = None, body: dict | None = None, headers: dict | None = None, key: str | None = None) -> tuple[int, dict, dict]:
    h = {"Accept": "application/json", **(headers or {})}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    if method == "POST":
        h["Idempotency-Key"] = key or uuid.uuid4().hex
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    for attempt in range(4):  # a dropped connection is retried: the Idempotency-Key makes a repeated POST the stored answer, a GET is harmless
        try:
            with urllib.request.urlopen(req, timeout=90, context=CTX) as r:
                return r.status, json.loads(r.read() or b"{}"), dict(r.headers)
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}"), dict(e.headers)
            except ValueError:
                return e.code, {}, dict(e.headers)
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError) as e:
            if attempt == 3:
                raise
            print(f"    (network error {type(e).__name__}, retrying)")
            time.sleep(2 + attempt * 3)
    raise RuntimeError("unreachable")


def note(step: str, status: int, doc: dict, **extra) -> None:
    err = doc.get("error") or {}
    LOG.append({"step": step, "http": status, "error_code": err.get("code"), "error_message": (err.get("message") or "")[:160] or None, **extra})
    print(f"  {step}: HTTP {status}" + (f" {err.get('code')} {(err.get('message') or '')[:100]}" if err else "") + (f"  {extra}" if extra else ""))


def check(ok: bool, what: str) -> None:
    LOG.append({"assert": what, "ok": bool(ok)})
    print(("  PASS " if ok else "  FAIL ") + what)
    if not ok:
        save()
        sys.exit(1)


def save() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"f8_proof_{datetime.now(UTC).strftime('%Y%m%d')}.json"
    prior = json.loads(path.read_text()) if path.exists() else []
    path.write_text(json.dumps([*prior, {"at": datetime.now(UTC).isoformat(), "stage": STAGE, "steps": LOG}], indent=1) + "\n")


def state() -> dict:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def put_state(d: dict) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps({**state(), **d}, indent=1) + "\n")


def login(user: str, pw: str) -> str:
    st, d, _ = call("POST", "/v1/auth/login", body={"email": f"{user}@a.scan.example", "password": pw})
    note(f"login {user}", st, d)
    check(st == 200, f"{user} signs in")
    return d["data"]["token"]


def reauth(token: str, pw: str) -> dict:
    st, d, _ = call("POST", "/v1/auth/reauth", token, {"password": pw})
    check(st == 200, "re-authentication with the password")
    return {"X-Reauth-Token": d["data"]["reauth_token"]}


def action(token: str, aid: str) -> dict:
    st, d, _ = call("GET", "/v1/action-requests?limit=200", token)
    return next(a for a in d["data"] if a["id"] == aid)


def wait_status(token: str, aid: str, want: set[str], seconds: int = 240) -> dict:
    end = time.time() + seconds
    last = None
    while time.time() < end:
        a = action(token, aid)
        if a["status"] != last:
            last = a["status"]
            print(f"    status {last} ({a.get('result', {}).get('status') if a.get('result') else None})")
        if a["status"] in want:
            return a
        time.sleep(5)
    return action(token, aid)


def propose(token: str, case: str, evidence: list[str], action_type: str = "isolate_host", **extra) -> dict:
    body = {"action_type": action_type, "target": TARGET, "rationale": "F8 live proof: containment of a lab host on analyst request", "evidence_ids": evidence, "risk_level": "medium",
            "expected_effect": "the lab agent is isolated from the network except the manager", **extra}
    st, d, _ = call("POST", f"/v1/cases/{case}/action-requests", token, body)
    note(f"propose {action_type}", st, d, action_id=(d.get("data") or {}).get("id"))
    check(st == 201, f"{action_type} proposed")
    return d["data"]


def approve(token: str, aid: str, reason: str) -> tuple[int, dict]:
    st, d, _ = call("POST", f"/v1/action-requests/{aid}/approvals", token, {"decision": "approve", "reason": reason})
    note("approve", st, d)
    return st, d


def stage_prepare(pw: str) -> None:
    admin, resp, mgr, analyst = login("admin", pw), login("responder", pw), login("manager", pw), login("analyst", pw)
    mgr_b_st, mgr_b_doc, _ = call("POST", "/v1/auth/login", body={"email": "manager@b.scan.example", "password": pw})
    check(mgr_b_st == 200, "tenant b manager signs in (cross-tenant control)")
    mgr_b = mgr_b_doc["data"]["token"]
    ca = (ROOT / "deploy/prod/out/wazuh/manager-api-ca.pem").read_text()
    secret = (ROOT / "deploy/prod/secrets/wazuh_ar_password").read_text().strip()
    st, d, _ = call("GET", "/v1/connectors", admin)
    existing = [c for c in d["data"] if c["name"] == CONNECTOR_NAME and c["type"] == "wazuh_response"]
    if existing:
        cid = existing[0]["id"]
        print(f"  reusing connector {cid}")
    else:
        cfg = {"manager_url": "https://wazuh-manager:55000", "indexer_url": "http://wazuh-indexer:9200", "username": "tp-ar", "agent_ids": "001", "host_agent_ids": f"{TARGET}=001", "ca_pem": ca}
        st, d, _ = call("POST", "/v1/connectors", admin, {"type": "wazuh_response", "name": CONNECTOR_NAME, "secret": secret, "config": cfg}, headers=reauth(admin, pw))
        note("create connector (secret and CA are not echoed)", st, d)
        check(st == 201 and "BEGIN" not in json.dumps(d) and secret not in json.dumps(d), "connector created; the response holds no certificate and no secret")
        cid = d["data"]["id"]
        check(str(d["data"]["config"].get("ca_pem", "")).startswith("certificate sha256:"), "the CA is shown only as fingerprint and expiry")
    st, d, _ = call("POST", f"/v1/connectors/{cid}/test", admin, {})
    note("connection test", st, d, ok=(d.get("data") or {}).get("ok"), diagnostics=(d.get("data") or {}).get("diagnostics"))
    check(st == 200 and (d.get("data") or {}).get("ok") is True, "the connection test answers ok (from an API build that includes the live manager check it also proves the TLS and the credentials; the dry run below proves them on every build)")
    st, d, _ = call("GET", "/v1/alerts?limit=1", resp)
    alert = d["data"][0]
    st, d, _ = call("GET", f"/v1/alerts/{alert['id']}", resp)
    evidence = [e["id"] for e in d["data"].get("evidence", [])][:2]
    check(bool(evidence), "an alert with evidence exists in tenant a")
    st, d, _ = call("POST", "/v1/cases", resp, {"title": "F8 live proof: containment", "severity": "high", "alert_ids": [alert["id"]]})
    note("open case", st, d)
    check(st == 201, "case opened")
    case = d["data"]["id"]
    st, d, _ = call("POST", f"/v1/cases/{case}/action-requests", analyst, {"action_type": "isolate_host", "target": TARGET, "rationale": "x" * 10, "evidence_ids": evidence, "risk_level": "medium", "expected_effect": "x"})
    note("analyst proposes (must be refused)", st, d)
    check(st == 403, "an analyst cannot propose a response action")
    act = propose(resp, case, evidence)
    aid = act["id"]
    st, d, _ = call("POST", f"/v1/action-requests/{aid}/dry-run", resp)
    note("dry run", st, d, expected_effect=(d.get("data") or {}).get("expected_effect"), warnings=(d.get("data") or {}).get("warnings"))
    check(st == 200 and "tp-lab-agent" in json.dumps(d), "the dry run, which asks the manager through the pinned TLS with the connector's credentials, describes the isolation on the lab agent")
    st, d, _ = call("POST", f"/v1/action-requests/{aid}/execute", resp)
    note("execute before approval", st, d)
    check(st == 409 and d["error"]["code"] == "ACTION_APPROVAL_REQUIRED", "execute is refused before approval")
    st, d, _ = call("GET", "/v1/action-requests?limit=200", mgr_b)
    check(aid not in json.dumps(d), "tenant b cannot see tenant a's action")
    st, d, _ = call("POST", f"/v1/action-requests/{aid}/execute", mgr_b)
    check(st in (404, 403), "tenant b cannot execute it")
    # separation of duties: a manager who PROPOSED an action cannot approve it
    own = propose(mgr, case, evidence)
    st, d = approve(mgr, own["id"], "approving my own proposal")
    check(st == 403 and "separation" in json.dumps(d).lower(), "a proposer cannot approve their own action (separation of duties)")
    call("POST", f"/v1/action-requests/{own['id']}/approvals", mgr, {"decision": "reject", "reason": "closing the separation-of-duties control"})
    st, d = approve(resp, aid, "the requester approving their own request")
    check(st == 403, "the requester cannot approve (no approver permission)")
    st, d = approve(mgr, aid, "Evidence reviewed in the F8 live proof; isolation of the lab agent is proportionate.")
    check(st == 200 and d["data"]["status"] == "approved", "a different person approves")
    put_state({"connector_id": cid, "case_id": case, "evidence": evidence, "action_id": aid, "exec_key": "f8-" + uuid.uuid4().hex, "release_id": None, "release_key": None, "refuse_id": None})  # a new run forgets the release and refusal of the previous one
    print("\nREADY. Lane OPS: capture BEFORE (iptables -S, active-responses.log, alerts.json count), then run the 'execute' stage.")


def stage_execute(pw: str) -> None:
    resp, mgr = login("responder", pw), login("manager", pw)
    s = state()
    aid, key = s["action_id"], s["exec_key"]
    st, d, h0 = call("POST", f"/v1/action-requests/{aid}/execute", resp, key=key)
    replayed = h0.get("Idempotent-Replay") == "true"  # a re-run of this stage after an interruption: the key makes it the stored answer, never a second command
    note("execute (key K1)", st, d, action_status=(d.get("data") or {}).get("status"), result_status=((d.get("data") or {}).get("result") or {}).get("status"))
    check(st == 200 and (d["data"]["status"] == "executing" and d["data"]["executed_at"] is None or replayed), "execute answers 'executing', never 'executed' on send" + (" (replayed answer of K1)" if replayed else ""))
    check(replayed or ((d["data"]["result"] or {}).get("status") in ("sent", "sent_unknown") and (d["data"]["result"] or {}).get("simulated") is False), "the result says 'sent' and 'simulated: false'")
    final = wait_status(resp, aid, {"executed", "failed"})
    r = final.get("result") or {}
    LOG.append({"final_status": final["status"], "result_status": r.get("status"), "confirmed": r.get("confirmed"), "evidence": r.get("evidence"), "agents": r.get("agents"), "command": r.get("command")})
    check(final["status"] == "executed" and r.get("confirmed") is True and (r.get("evidence") or {}).get("alert_id"), "the action is 'executed' only after the manager's active-response alert confirmed it (alert id recorded)")
    st, d2, h = call("POST", f"/v1/action-requests/{aid}/execute", resp, key=key)
    note("replay of the SAME key", st, d2, replay_header=h.get("Idempotent-Replay"))
    check(st == 200 and h.get("Idempotent-Replay") == "true" and d2["data"]["id"] == aid, "replaying the key answers the STORED first answer (Idempotent-Replay: true), it sends nothing")
    st, d3, _ = call("POST", f"/v1/action-requests/{aid}/execute", mgr)
    note("execute again with a NEW key", st, d3, action_status=(d3.get("data") or {}).get("status"))
    check(st == 200 and d3["data"]["status"] == "executed", "an executed action is reported, never re-run")
    print("\nDONE. Lane OPS: capture AFTER (iptables -S shows the isolation; the manager's alerts.json has exactly ONE entry for this action, not two).")


def stage_release(pw: str) -> None:
    resp, mgr = login("responder", pw), login("manager", pw)
    s = state()
    parent = s["action_id"]
    if s.get("release_id") and s.get("release_key"):  # a re-run after an interruption: the release was already proposed, approved and sent with this key; resume at the wait
        rid, key = s["release_id"], s["release_key"]
        print(f"  resuming release {rid}")
        st, d, h = call("POST", f"/v1/action-requests/{rid}/execute", resp, key=key)
        note("execute the release (replay of the saved key)", st, d, action_status=(d.get("data") or {}).get("status"), replay=h.get("Idempotent-Replay"))
        final = wait_status(resp, rid, {"executed", "failed"})
        r = final.get("result") or {}
        LOG.append({"final_status": final["status"], "effect": r.get("effect"), "confirmed": r.get("confirmed"), "evidence": r.get("evidence")})
        check(final["status"] == "executed" and r.get("effect") == "delete" and r.get("confirmed") is True, "the release is confirmed by the manager's alert for the 'delete' command")
        check(action(resp, parent).get("result", {}).get("released_by_action_id") == rid, "the isolation records that it was released, and by which action")
        print("\nDONE. Lane OPS: capture AFTER (iptables -S no longer shows the isolation).")
        return
    rel = propose(resp, s["case_id"], [], "release_host", parent_action_id=parent)
    rid = rel["id"]
    check(rel["parent_action_id"] == parent and rel["status"] == "pending_approval", "release_host is proposed against the isolation and waits for approval")
    st, d, _ = call("POST", f"/v1/cases/{s['case_id']}/action-requests", resp, {"action_type": "release_host", "target": TARGET, "rationale": "a second release while one is pending", "evidence_ids": [], "risk_level": "medium", "expected_effect": "x", "parent_action_id": parent})
    note("a second release of the same host", st, d)
    check(st == 409, "only one release of a host may be in progress")
    st, d, _ = call("POST", f"/v1/action-requests/{rid}/dry-run", resp)
    note("dry run of the release", st, d, expected_effect=(d.get("data") or {}).get("expected_effect"))
    check(st == 200, "dry run of the release works")
    st, d, _ = call("POST", f"/v1/action-requests/{rid}/execute", resp)
    check(st == 409 and d["error"]["code"] == "ACTION_APPROVAL_REQUIRED", "a release needs approval like any other action")
    st, d = approve(mgr, rid, "The lab agent is clean; releasing the isolation in the F8 live proof.")
    check(st == 200, "a different person approves the release")
    key = "f8-rel-" + uuid.uuid4().hex
    put_state({"release_id": rid, "release_key": key})
    print("  Lane OPS: capture BEFORE the release now; press on in ~60 s or run again once ready (this command continues).")
    st, d, _ = call("POST", f"/v1/action-requests/{rid}/execute", resp, key=key)
    note("execute the release", st, d, action_status=(d.get("data") or {}).get("status"))
    check(st == 200 and d["data"]["status"] == "executing", "the release is 'executing' until the manager confirms the 'delete' alert")
    final = wait_status(resp, rid, {"executed", "failed"})
    r = final.get("result") or {}
    LOG.append({"final_status": final["status"], "effect": r.get("effect"), "confirmed": r.get("confirmed"), "evidence": r.get("evidence")})
    check(final["status"] == "executed" and r.get("effect") == "delete" and r.get("confirmed") is True, "the release is confirmed by the manager's alert for the 'delete' command")
    check(action(resp, parent).get("result", {}).get("released_by_action_id") == rid, "the isolation records that it was released, and by which action")
    print("\nDONE. Lane OPS: capture AFTER (iptables -S no longer shows the isolation).")


def stage_refuse(pw: str) -> None:
    resp, mgr = login("responder", pw), login("manager", pw)
    s = state()
    act = propose(resp, s["case_id"], s["evidence"])
    st, d = approve(mgr, act["id"], "Approved for the refused-before-sent check of the F8 live proof.")
    check(st == 200, "approved")
    put_state({"refuse_id": act["id"]})
    st, d, _ = call("POST", f"/v1/action-requests/{act['id']}/execute", resp)
    note("execute with the manager stopped", st, d)
    check(st == 503 and d["error"]["code"] == "CONNECTOR_UNAVAILABLE", "execute is refused with a clean 503 while the manager is down")
    a = action(resp, act["id"])
    check(a["status"] == "approved" and not a.get("result"), "nothing was sent: the action is still 'approved' and has no result")
    print("\nDONE. Lane OPS: start the manager and wait until healthy, then run the 'recover' stage.")


def stage_recover(pw: str) -> None:
    resp, mgr = login("responder", pw), login("manager", pw)
    s = state()
    aid = s["refuse_id"]
    st, d, _ = call("POST", f"/v1/action-requests/{aid}/execute", resp)
    note("execute the same action, manager back", st, d, action_status=(d.get("data") or {}).get("status"))
    check(st == 200 and d["data"]["status"] == "executing", "the same approved action now runs")
    final = wait_status(resp, aid, {"executed", "failed"})
    check(final["status"] == "executed" and (final.get("result") or {}).get("confirmed") is True, "and is confirmed by the manager's alert")
    rel = propose(resp, s["case_id"], [], "release_host", parent_action_id=aid)
    approve(mgr, rel["id"], "Releasing the host isolated by the recovery step.")
    st, d, _ = call("POST", f"/v1/action-requests/{rel['id']}/execute", resp)
    check(st == 200, "release executes")
    done = wait_status(resp, rel["id"], {"executed", "failed"})
    check(done["status"] == "executed", "and is confirmed: the lab agent ends released")


STAGE = ""


def main() -> int:
    global BASE, STAGE
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("stage", choices=["prepare", "execute", "release", "refuse", "recover"])
    ap.add_argument("--base", default=BASE)
    a = ap.parse_args()
    BASE, STAGE = a.base, a.stage
    pw = (ROOT / "deploy/prod/out/security/.scan-password").read_text().strip()
    print(f"F8 live proof, stage {a.stage}, {BASE}")
    {"prepare": stage_prepare, "execute": stage_execute, "release": stage_release, "refuse": stage_refuse, "recover": stage_recover}[a.stage](pw)
    save()
    print(f"stage {a.stage}: all assertions held; transcript in deploy/prod/out/live/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
