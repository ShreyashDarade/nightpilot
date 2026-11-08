"""Capture the response examples of the OpenAPI document from the REAL API.

    uv run python scripts/gen_openapi_examples.py            # rewrites Backend/api/triagepilot_api/core/openapi_response_examples.json

The API runs in process (real HTTP through the TestClient, a fresh SQLite database seeded with the product's own demo tenants, the real Docker-events capture ingested as agent telemetry),
the script performs the calls of the detectors / findings / agents / scans / rules / decoys / notification-rules routes a console user would make, and stores each answer exactly as the API
gave it, shortened (lists to two items, long texts to 300 characters; nothing is invented). ``core/openapi_extras.declare_response_examples`` adds the file to the document and
tests/contract/test_api_openapi_examples.py proves that every stored example still validates against the response model of its route. Re-run this script when a response changes shape.
The data is the demo tenant's (names like "billing-assistant" are the script's own inputs), never a customer's.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "Backend" / "api" / "triagepilot_api" / "core" / "openapi_response_examples.json"
TMP = Path(tempfile.mkdtemp(prefix="tp-oaex-"))
for k, v in {"TP_ENV": "test", "TP_DATABASE_URL": f"sqlite:///{(TMP / 'ex.db').as_posix()}", "TP_BLOB_DIR": str(TMP / "blobs"), "TP_JWT_SECRET": "examples-jwt-secret-0123456789abcdef012345",
             "TP_RUN_TOKEN_SECRET": "examples-run-secret-0123456789abcdef012345", "TP_SECRETS_KEY": "examples-secrets-key-0123456789abcdef012345", "TP_LOGIN_RATE_LIMIT_PER_MIN": "100000",
             "TP_SCHEDULER_ENABLED": "false", "TP_RUN_EXECUTOR": "sync", "TP_AUDIT_CHAIN_MODE": "inline", "TP_INCIDENT_REFRESH": "inline", "TP_INTAKE_CONSUMERS": "0", "TP_INGEST_MODE": "sync",
             "TP_OUTBOUND_ALLOW": "127.0.0.1,localhost"}.items():
    os.environ.setdefault(k, v)
sys.path.insert(0, str(REPO / "tests" / "contract"))

from fastapi.testclient import TestClient  # noqa: E402

from triagepilot_api.main import app  # noqa: E402
from triagepilot_api.seed import ROLE_ACCOUNTS, seed, seed_demo_case  # noqa: E402

TENANT = "tnt_acme"
AGENT_EVENTS = REPO / "data" / "replay" / "docker-events-agent.jsonl"
STACK_EVENTS = REPO / "data" / "replay" / "docker-events-stack.jsonl"
captured: dict[str, dict] = {}


_DECOY_MARKER = re.compile(r"(tp-decoy-[a-z]+-)[0-9a-f]{16}")


def shorten(v, depth=0):
    if isinstance(v, list):
        return [shorten(x, depth + 1) for x in v[:2]]
    if isinstance(v, dict):
        return {k: shorten(x, depth + 1) for k, x in v.items()}
    if isinstance(v, str):
        v = _DECOY_MARKER.sub(lambda m: m.group(1) + "0" * 16, v)  # a decoy marker of the throwaway demo tenant is shown as an obvious placeholder (commit 4cf6699), never as a random-looking token
        if len(v) > 300:
            return v[:297] + "..."
    return v


class Sink(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        self.rfile.read(int(self.headers.get("content-length", 0)))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):  # noqa: ANN002
        pass


def main() -> int:
    sink = HTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=sink.serve_forever, daemon=True).start()
    with TestClient(app) as c:
        if seed(reset=False, history=False):
            seed_demo_case()

        def login(role):
            r = c.post("/v1/auth/login", json={"email": ROLE_ACCOUNTS[(TENANT, role)], "password": "demo1234"})
            return {"Authorization": "Bearer " + r.json()["data"]["token"]}

        admin, manager, responder, analyst = login("admin"), login("manager"), login("responder"), login("analyst")

        def idem(h):
            return {**h, "Idempotency-Key": "ex-" + uuid.uuid4().hex}

        def call(method, template, path, headers, *, ok_status, key=None, **kw):
            r = c.request(method, path, headers=idem(headers) if method != "GET" else headers, **kw)
            assert r.status_code == ok_status, (method, path, r.status_code, r.text[:300])
            if r.headers.get("content-type", "").startswith("application/json") and r.content:
                captured[f"{method} {template}"] = {"status": r.status_code, "example": shorten(r.json())}
            return r

        # real telemetry first: the agent collector's Docker events become findings where a detector fires
        for src in (AGENT_EVENTS, STACK_EVENTS):
            if src.is_file():
                lines = [json.loads(ln) for ln in src.read_text(encoding="utf-8").splitlines() if ln.strip()][:150]
                for i in range(0, len(lines), 25):
                    c.post("/v1/ingest/events", headers=idem(manager), json={"source": "agent", "events": lines[i:i + 25]})
        dets = call("GET", "/v1/detectors", "/v1/detectors", analyst, ok_status=200).json()["data"]["items"]
        call("GET", "/v1/detectors/{detector_id}", f"/v1/detectors/{dets[0]['id']}", analyst, ok_status=200)
        call("GET", "/v1/detectors/{detector_id}/findings", f"/v1/detectors/{dets[0]['id']}/findings?limit=5", analyst, ok_status=200)
        call("GET", "/v1/findings", "/v1/findings?limit=5", analyst, ok_status=200)
        call("PATCH", "/v1/detectors/{detector_id}", "/v1/detectors/intrusion.discovery_burst", admin, ok_status=200,
             json={"enabled": True, "config": {"min_distinct_commands": 6}, "reason": "lower the discovery-burst threshold for the jump hosts"})
        call("GET", "/v1/protection/summary", "/v1/protection/summary", analyst, ok_status=200)
        # agents
        a = call("POST", "/v1/agents", "/v1/agents", admin, ok_status=201, json={"name": "billing-assistant", "kind": "external", "allowed_actions": ["read_alerts", "open_case"],
                                                                                "allowed_egress": ["api.example.com", "*.corp.example.com:8443"], "decoys": True}).json()["data"]
        call("PATCH", "/v1/agents/{agent_id}", f"/v1/agents/{a['id']}", admin, ok_status=200, json={"disabled": True, "reason": "key rotated after the credential decoy tripped"})
        call("GET", "/v1/agents", "/v1/agents", analyst, ok_status=200)
        call("POST", "/v1/agents/collector/heartbeat", "/v1/agents/collector/heartbeat", manager, ok_status=200,
             json={"collector_id": "collector-01", "version": "1.0.0", "ship_state": "ok", "queue_depth": 0, "shipped_total": 1250, "sources": [{"name": "docker", "state": "ok", "events_total": 1100}]})
        call("GET", "/v1/protection/ai-agent-safety", "/v1/protection/ai-agent-safety", analyst, ok_status=200)
        # decoys
        d = call("POST", "/v1/decoys", "/v1/decoys", manager, ok_status=201, json={"kind": "api_key", "name": "billing service key", "placement": "environment of the billing agent's container"}).json()["data"]
        call("GET", "/v1/decoys", "/v1/decoys", analyst, ok_status=200)
        call("POST", "/v1/decoys/{decoy_id}/retire", f"/v1/decoys/{d['id']}/retire", manager, ok_status=200)
        # rules: import, test, two-person promotion, disable
        from triagepilot_api.routes.detection.rules import RuleImport

        rule_yaml = RuleImport.model_config["json_schema_extra"]["examples"][0]["yaml"]
        rule = call("POST", "/v1/rules", "/v1/rules", responder, ok_status=201, json={"yaml": rule_yaml}).json()["data"]
        rid = rule["id"]
        call("GET", "/v1/rules", "/v1/rules", analyst, ok_status=200)
        call("GET", "/v1/rules/{rule_id}", f"/v1/rules/{rid}", analyst, ok_status=200)
        c.get(f"/v1/rules/{rid}/export", headers=analyst)
        call("POST", "/v1/rules/{rule_id}/test", f"/v1/rules/{rid}/test", responder, ok_status=200)
        # promote and disable answer with the same Rule shape; a rule can only be promoted after a passing fixture test, which needs real Wazuh/Elastic events as fixtures: no example is stored for them
        # a repository scan from an upload
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            zi = zipfile.ZipInfo("package.json")
            zi.external_attr = 0o100644 << 16
            z.writestr(zi, '{"name": "billing-ui", "version": "2.3.0", "scripts": {"test": "node test.js"}}')
        s = call("POST", "/v1/scans/repositories", "/v1/scans/repositories", analyst, ok_status=202, files={"archive": ("repo.zip", buf.getvalue(), "application/zip")}).json()["data"]
        for _ in range(60):
            if c.get(f"/v1/scans/{s['id']}", headers=analyst).json()["data"]["status"] not in ("queued", "running"):
                break
            time.sleep(0.5)
        call("GET", "/v1/scans/{scan_id}", f"/v1/scans/{s['id']}", analyst, ok_status=200)
        call("GET", "/v1/scans", "/v1/scans?limit=5", analyst, ok_status=200)
        # notification rules: a webhook channel (the sink above answers 200), the rule, a test delivery, the delivery log
        reauth = c.post("/v1/auth/reauth", headers=admin, json={"password": "demo1234"}).json()["data"]["reauth_token"]
        ch = c.post("/v1/notification-channels", headers={**idem(admin), "X-Reauth-Token": reauth}, json={"kind": "webhook", "name": "SOC webhook", "events": ["report.ready"], "enabled": True,
                                                                                                         "config": {"url": f"http://127.0.0.1:{sink.server_address[1]}/hook"}, "secret": "examples-signing-secret-0123456789"})
        assert ch.status_code == 201, ch.text
        nr = call("POST", "/v1/notification-rules", "/v1/notification-rules", admin, ok_status=201, json={"name": "High and critical findings to the SOC channel", "channel_id": ch.json()["data"]["id"],
                                                                                                       "match": {"categories": ["implant", "ai_agent"], "min_severity": "high", "detector_ids": []}}).json()["data"]
        call("GET", "/v1/notification-rules", "/v1/notification-rules", admin, ok_status=200)
        call("POST", "/v1/notification-rules/{notification_rule_id}/test", f"/v1/notification-rules/{nr['id']}/test", admin, ok_status=202)
        call("GET", "/v1/notification-rules/{notification_rule_id}/deliveries", f"/v1/notification-rules/{nr['id']}/deliveries", admin, ok_status=200)
        c.delete(f"/v1/notification-rules/{nr['id']}", headers=idem(admin))
    sink.shutdown()
    OUT.write_text(json.dumps(dict(sorted(captured.items())), indent=1, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"{len(captured)} response examples written to {OUT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
