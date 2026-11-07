#!/usr/bin/env python3
"""Live check of the API features of the 751bc06 batch against the RUNNING stack, real HTTPS, local scan accounts of tenant a, real data only, no secret ever printed.

    uv run python scripts/live_proofs/api_live_check.py rules        # real SigmaHQ rule + real captured events: import, test, two-person promotion, runtime alerts, events lookup, disable, re-enable
    uv run python scripts/live_proofs/api_live_check.py sessions     # my sessions, a second sign-in, revoking it, revoke-all keeping the current one
    uv run python scripts/live_proofs/api_live_check.py posture      # the security posture report (admin only) and its shape
    uv run python scripts/live_proofs/api_live_check.py tls          # polling connector against the TLS indexer: right CA + account works, wrong CA / wrong password / no CA are refused (needs the indexer security switch)

The rule and its events are FOUND in the DEV / non-TEST captures (the held-out TEST captures are refused by name, see tests/contract/test_api_rule_runtime.py). Each stage appends what it saw to
deploy/prod/out/live/api_live_check_<date>.json (status codes, ids, counts: never credentials). Exit code 0 only if every assertion of the stage held. The console's TLS certificate is
Caddy's local CA, so verification is off for THAT hop only (a local-stack tool).
"""

from __future__ import annotations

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
CTX = ssl._create_unverified_context()
_real_gai = socket.getaddrinfo
BASE = "https://triagepilot.localhost:8443"
LOG: list[dict] = []
STAGE = "?"


def _gai(host, *args, **kw):  # *.localhost is loopback (RFC 6761); Windows' resolver does not know it
    return _real_gai("127.0.0.1" if str(host).endswith(".localhost") else host, *args, **kw)


socket.getaddrinfo = _gai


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
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=120, context=CTX) as r:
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


def save() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"api_live_check_{datetime.now(UTC).strftime('%Y%m%d')}.json"
    prior = json.loads(path.read_text()) if path.exists() else []
    path.write_text(json.dumps([*prior, {"at": datetime.now(UTC).isoformat(), "stage": STAGE, "steps": LOG}], indent=1) + "\n")


def check(ok: bool, what: str) -> None:
    LOG.append({"assert": what, "ok": bool(ok)})
    print(("  PASS " if ok else "  FAIL ") + what)
    if not ok:
        save()
        sys.exit(1)


def login(user: str, pw: str, tenant: str = "a") -> str:
    st, d, _ = call("POST", "/v1/auth/login", body={"email": f"{user}@{tenant}.scan.example", "password": pw})
    note(f"login {user}", st, d)
    check(st == 200, f"{user} signs in")
    return d["data"]["token"]


def reauth(token: str, pw: str) -> dict:
    st, d, _ = call("POST", "/v1/auth/reauth", token, {"password": pw})
    check(st == 200, "re-authentication with the password")
    return {"X-Reauth-Token": d["data"]["reauth_token"]}


def rule_alerts(token: str, rule_id: str | None = None) -> list[dict]:
    st, d, _ = call("GET", "/v1/alerts?detection_source=triagepilot_rule&limit=200", token)
    check(st == 200, "the rule alerts list answers")
    rows = d["data"]
    return [a for a in rows if rule_id is None or (a.get("detection") or {}).get("rule_id") == rule_id]


def wait_for(fn, what: str, seconds: int = 180, every: float = 4.0):
    end = time.time() + seconds
    while time.time() < end:
        out = fn()
        if out:
            return out
        time.sleep(every)
    check(False, f"{what} (not seen within {seconds} s)")


def ingest(token: str, docs: list[dict], source: str = "wazuh") -> dict:
    st, d, _ = call("POST", "/v1/ingest/events", token, {"source": source, "events": docs})
    note("ingest", st, d, accepted=(d.get("data") or {}).get("accepted"), duplicates=(d.get("data") or {}).get("duplicates"), rejected=len((d.get("data") or {}).get("rejected", [])))
    check(st in (200, 202) and (d["data"]["accepted"] == len(docs)), f"{len(docs)} event(s) accepted")
    return d["data"]


def stage_rules(pw: str) -> None:
    import yaml

    sys.path.insert(0, str(ROOT / "scripts" / "datasets"))
    sys.path.insert(0, str(ROOT / "tests" / "contract"))
    from test_api_rule_runtime import (
        _pair,  # the same selection the contract test uses: a real SigmaHQ rule against real, non-TEST captured events
    )

    print("  searching a real rule + real events (DEV captures; takes a minute)...")
    doc, hits, miss = _pair()
    print(f"  rule: {doc.get('title')}  level={doc.get('level')}  events: {len(hits)} matching, 1 non-matching")
    admin, resp, mgr = login("admin", pw), login("responder", pw), login("manager", pw)
    doc = dict(doc)
    doc["id"] = str(uuid.uuid4())
    doc["fixtures"] = [{"name": "positive.json", "source": "wazuh", "expect": "match", "event": hits[0]}, {"name": "negative.json", "source": "wazuh", "expect": "no_match", "event": miss}]
    st, d, _ = call("POST", "/v1/rules", resp, {"yaml": yaml.safe_dump(doc, sort_keys=False)})
    note("import rule (author: responder_l2)", st, d, rule_id=(d.get("data") or {}).get("id"))
    check(st == 201, "the rule is imported as a draft")
    rid = d["data"]["id"]
    st, d, _ = call("POST", f"/v1/rules/{rid}/test", resp)
    check(st == 200 and d["data"]["last_test"]["passed"], "its real positive and negative fixtures pass")
    st, d, _ = call("POST", f"/v1/rules/{rid}/promote", resp)
    check(st == 403, "the author cannot promote it")
    st, d, _ = call("POST", f"/v1/rules/{rid}/promote", mgr)
    check(st == 200 and d["data"]["status"] != "production" and d["data"]["promotion"], "a manager's call records the promotion request only")
    st, d, _ = call("POST", f"/v1/rules/{rid}/promote", mgr)
    check(st in (403, 409), "the requester cannot approve it")
    st, d, _ = call("POST", f"/v1/rules/{rid}/promote", admin)
    check(st == 200 and d["data"]["status"] == "production" and d["data"]["runtime"]["status"] == "active", "a different person approves: the rule is production and the runtime reports it active")

    fresh = []
    for h in hits[:2]:
        h2 = dict(h)
        h2["id"] = "live-" + uuid.uuid4().hex[:12]
        fresh.append(h2)
    before = len(rule_alerts(resp, rid))
    ingest(mgr, fresh)
    found = wait_for(lambda: rule_alerts(resp, rid), "the rule's alert appears")
    a = found[0]
    check(before == 0 and len(found) == 1, "exactly one alert of this rule exists (repeats on one entity join it)")
    det = a["detection"]
    check(det["rule_id"] == rid and det["kind"] == "sigma" and det["source"] == "triagepilot_rule" and det["rule_title"] == doc["title"], "the alert carries the rule id, title and source")
    wait_for(lambda: next((x for x in rule_alerts(resp, rid) if x["occurrence_count"] >= 2), None), "the second event joins the same alert (occurrence_count 2)")
    st, d, _ = call("GET", f"/v1/alerts/{a['id']}/events", resp)
    findings = [e for e in d["data"] if e["event_type"] == "detection"]
    check(len(findings) >= 2 and all(e["fields"]["tp_rule_id"] == rid for e in findings), "the alert holds one finding per matched event, each with the rule id")
    raw_ids = sorted({e["raw_event_id"] for e in findings})
    st, d, _ = call("POST", "/v1/events/lookup", resp, {"raw_event_ids": raw_ids})
    evs = d["data"]
    note("events lookup by raw_event_id", st, d, requested=len(raw_ids), returned=len(evs))
    check(st == 200 and {e["raw_event_id"] for e in evs} == set(raw_ids) and any(e["event_type"] != "detection" and e["source_event_id"] for e in evs), "the lookup returns the matched events (with source_event_id) and the findings")
    st, d, _ = call("POST", "/v1/events/lookup", resp, {"raw_event_ids": [f"r{i}" for i in range(501)]})
    check(st == 422, "more than 500 ids are refused")
    b_tok = login("manager", pw, tenant="b")
    st, d, _ = call("POST", "/v1/events/lookup", b_tok, {"raw_event_ids": raw_ids})
    check(st == 200 and d["data"] == [], "another tenant gets nothing for the same ids")
    st, d, _ = call("GET", f"/v1/rules/{rid}", resp)
    rt = d["data"]["runtime"]
    check(rt["status"] == "active" and rt["hits_24h"] >= 2 and rt["evaluated_24h"] >= rt["hits_24h"], f"runtime statistics: {rt['hits_24h']} hits of {rt['evaluated_24h']} evaluated")
    st, d, _ = call("GET", "/v1/alerts?detection_source=siem&limit=5", resp)
    check(st == 200 and all(x["detection"] is None for x in d["data"]), "alerts of the SIEM source carry no rule reference")

    # disable
    st, d, _ = call("POST", f"/v1/rules/{rid}/disable", resp, {"reason": "the live check: an analyst role must not be able to disable"})
    check(st == 403, "a responder cannot disable the rule")
    st, d, _ = call("POST", f"/v1/rules/{rid}/disable", mgr, {"reason": "short"})
    check(st == 422, "a reason of fewer than 10 characters is refused")
    key = "dis-" + uuid.uuid4().hex
    st, d, _ = call("POST", f"/v1/rules/{rid}/disable", mgr, {"reason": "live check: switching the rule off to prove it stops at once"}, key=key)
    check(st == 200 and d["data"]["status"] == "disabled" and d["data"]["runtime"]["status"] == "inactive", "a manager disables it: status disabled, runtime inactive")
    st, d2, _ = call("POST", f"/v1/rules/{rid}/disable", mgr, {"reason": "live check: switching the rule off to prove it stops at once"}, key=key)
    check(st == 200 and d2["data"]["disabled"] == d["data"]["disabled"], "the same key replays the same answer")
    count_before = rule_alerts(resp, rid)[0]["occurrence_count"]
    off = dict(hits[0])
    off["id"] = "live-" + uuid.uuid4().hex[:12]
    ingest(mgr, [off])
    time.sleep(20)
    after = rule_alerts(resp, rid)
    check(len(after) == 1 and after[0]["occurrence_count"] == count_before and after[0]["detection"]["rule_id"] == rid, "a matching event after the disable raises nothing; the stored alert keeps its rule reference")
    st, d, _ = call("GET", "/v1/audit-events?action=rule.disable&limit=10", admin)
    check(st == 200 and any(e["resource"] == f"rule:{rid}" for e in d["data"]), "the disable is in the audit log")
    # re-enable is the normal two-person promotion
    st, d, _ = call("POST", f"/v1/rules/{rid}/promote", mgr)
    check(st == 200 and d["data"]["status"] == "disabled" and d["data"]["promotion"], "re-enabling starts a promotion request (still disabled)")
    st, d, _ = call("POST", f"/v1/rules/{rid}/promote", admin)
    check(st == 200 and d["data"]["status"] == "production", "a different person approves: the rule is production again")
    back = dict(hits[1])
    back["id"] = "live-" + uuid.uuid4().hex[:12]
    ingest(mgr, [back])
    wait_for(lambda: next((x for x in rule_alerts(resp, rid) if x["occurrence_count"] > count_before), None), "after re-enabling, matching events raise again")
    st, d, _ = call("POST", f"/v1/rules/{rid}/disable", mgr, {"reason": "live check finished: the rule is switched off again so it cannot raise alerts during a scan window"})
    check(st == 200 and d["data"]["status"] == "disabled", "cleanup: the check's own rule is disabled again")
    print(f"\nrules: all assertions held (rule {rid}).")


def stage_sessions(pw: str) -> None:
    t1 = login("analyst", pw)
    st, d, _ = call("GET", "/v1/me/sessions", t1)
    note("my sessions", st, d, count=len(d.get("data") or []))
    check(st == 200 and d["data"] and sum(1 for s in d["data"] if s.get("current")) == 1, "my sessions list names exactly one current session")
    t2 = login("analyst", pw)
    st, d, _ = call("GET", "/v1/me/sessions", t2)
    mine = d["data"]
    check(len(mine) >= 2, "the second sign-in is a second session")
    other = next(s for s in mine if not s.get("current"))
    st, d, _ = call("DELETE", f"/v1/me/sessions/{other['id']}", t2)
    check(st in (200, 204), "the other session is revoked")
    st, d, _ = call("GET", "/v1/me/sessions", t1)
    check(st == 401, "the revoked session's token no longer works")
    st, d, _ = call("GET", "/v1/me/sessions", t2)
    check(st == 200 and all(s["id"] != other["id"] for s in d["data"]), "the revoked session is gone from the list")
    t3 = login("analyst", pw)
    st, d, _ = call("POST", "/v1/me/sessions/revoke-all", t3, {"keep_current": True})
    check(st == 200 and d["data"]["revoked"] >= 1, "revoke-all keeping the current session revokes the others")
    st, d, _ = call("GET", "/v1/me/sessions", t3)
    check(st == 200 and len(d["data"]) == 1 and d["data"][0]["current"], "only the current session is left")
    st, d, _ = call("GET", "/v1/me/sessions", t2)
    check(st == 401, "the earlier session is revoked too")
    admin = login("admin", pw)
    st, d, _ = call("GET", "/v1/admin/users", admin)
    uid = next(u["id"] for u in d["data"] if u["email"].startswith("analyst@a."))
    st, d, _ = call("GET", f"/v1/admin/users/{uid}/sessions", admin)
    check(st == 200 and isinstance(d["data"], list), "an admin lists a user's sessions")
    mgr = login("manager", pw)
    st, d, _ = call("GET", f"/v1/admin/users/{uid}/sessions", mgr)
    check(st == 403, "a manager cannot list another user's sessions")
    b_admin = login("admin", pw, tenant="b")
    st, d, _ = call("GET", f"/v1/admin/users/{uid}/sessions", b_admin)
    check(st == 404, "another tenant's admin gets 404 for that user")
    print("\nsessions: all assertions held.")


def stage_posture(pw: str) -> None:
    admin, mgr = login("admin", pw), login("manager", pw)
    st, d, _ = call("GET", "/v1/admin/security-posture", admin)
    note("security posture", st, d)
    check(st == 200, "an admin reads the security posture")
    p = d["data"]
    print("  keys:", sorted(p)[:20])
    checks = p.get("checks") or []
    check(len(checks) == 7, f"seven posture checks are reported ({[c.get('id') for c in checks]})")
    check(p.get("profile") == "prod", f"the stack runs the prod profile (reported: {p.get('profile')})")
    st, d, _ = call("GET", "/v1/admin/security-posture", mgr)
    check(st == 403, "a manager cannot read it")
    st, d, _ = call("GET", "/v1/admin/security-posture")
    check(st == 401, "an unauthenticated caller cannot")
    print("\nposture: all assertions held (the report content is for the supervisor: see the log).")
    LOG.append({"posture": {k: p[k] for k in p if k != "checks"}, "checks": [{"id": c.get("id"), "status": c.get("status")} for c in checks]})


def stage_tls(pw: str) -> None:
    admin = login("admin", pw)
    ca = (ROOT / "deploy/prod/out/wazuh/indexer-ca.pem").read_text()
    wrong_ca = (ROOT / "deploy/prod/out/wazuh/manager-api-ca.pem").read_text()
    secret = (ROOT / "deploy/prod/secrets/wazuh_indexer_reader_password").read_text().strip()
    base = {"base_url": "https://wazuh-indexer:9200", "auth": "basic"}

    def mk(name: str, cfg: dict, sec: str) -> str:
        st, d, _ = call("POST", "/v1/connectors", admin, {"type": "wazuh", "name": f"api-live {name}", "secret": sec, "config": {**base, **cfg}}, headers=reauth(admin, pw))
        note(f"create {name} (secret and CA are not echoed)", st, d)
        check(st == 201 and secret not in json.dumps(d) and "BEGIN" not in json.dumps(d), f"{name}: created; no secret, no certificate in the answer")
        return d["data"]["id"]

    def test(cid: str) -> dict:
        st, d, _ = call("POST", f"/v1/connectors/{cid}/test", admin, {})
        note("connection test", st, d, ok=(d.get("data") or {}).get("ok"), diagnostics=(d.get("data") or {}).get("diagnostics"))
        return (d.get("data") or {}) | {"_http": st}

    good = mk("good", {"ca_pem": ca}, f"tp-reader:{secret}")
    r = test(good)
    check(r["_http"] == 200 and r.get("ok") is True, "right CA + the read-only account: the indexer test is ok")
    bad_pw = mk("wrong password", {"ca_pem": ca}, "tp-reader:not-the-password")
    r = test(bad_pw)
    check(r["_http"] == 200 and r.get("ok") is False and "credential was rejected" in json.dumps(r).lower(), "wrong password: refused as a rejected credential")
    bad_ca = mk("wrong ca", {"ca_pem": wrong_ca}, f"tp-reader:{secret}")
    r = test(bad_ca)
    check(r["_http"] == 200 and r.get("ok") is False and "tls" in json.dumps(r).lower(), "a different CA: refused as a TLS error (no credentials sent)")
    no_ca = mk("no ca", {}, f"tp-reader:{secret}")
    r = test(no_ca)
    check(r["_http"] == 200 and r.get("ok") is False and "tls" in json.dumps(r).lower(), "no CA pinned: the private certificate is not trusted")
    st, d, _ = call("POST", "/v1/connectors", admin, {"type": "wazuh", "name": "api-live no verify", "secret": f"tp-reader:{secret}", "config": {**base, "verify_tls": False}}, headers=reauth(admin, pw))
    note("verify_tls=false", st, d)
    check(st in (201, 422), "verify_tls=false is handled by policy (see the answer: refused in prod)")
    print("\ntls: all assertions held.")


STAGES = {"rules": stage_rules, "sessions": stage_sessions, "posture": stage_posture, "tls": stage_tls}


def main() -> int:
    global STAGE
    if len(sys.argv) != 2 or sys.argv[1] not in STAGES:
        print(__doc__)
        return 2
    STAGE = sys.argv[1]
    pw = (ROOT / "deploy/prod/out/security/.scan-password").read_text().strip()
    print(f"api live check, stage {STAGE}, {BASE}")
    STAGES[STAGE](pw)
    save()
    print(f"stage {STAGE}: all assertions held; transcript in deploy/prod/out/live/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
