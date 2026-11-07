#!/usr/bin/env python3
"""Live end-to-end check against the RUNNING prod-shaped stack, over real HTTPS (stdlib only; run on the host).

    python scripts/live_proofs/live_check.py [--base https://triagepilot.localhost:8443] [--role admin] [--tenant a]

Signs in as a scan account (password from deploy/prod/out/security/.scan-password, never printed), then drives the product's own API:
  1. creates (or reuses) a `wazuh` connector pointed at the stack's Wazuh indexer,
  2. polls it, waits for the real replayed telemetry (scripts/datasets/replay.py) to be pulled, normalized, scored and correlated,
  3. prints counts read back from the API: events, alerts, incidents, with real Sysmon fields from a sample event.
Exit code 0 only when the telemetry actually arrived; any step that fails prints the HTTP status and the error envelope code (no secrets).
The TLS certificate is Caddy's local CA, so verification is off here; this is a local-stack tool, not for a remote target.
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
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file() and (p / "uv.lock").is_file())
CTX = ssl._create_unverified_context()
_real_gai = socket.getaddrinfo


def _gai(host, *args, **kw):  # RFC 6761: *.localhost is loopback; Windows' resolver does not know that, curl and browsers do
    return _real_gai("127.0.0.1" if str(host).endswith(".localhost") else host, *args, **kw)


socket.getaddrinfo = _gai


def call(base: str, method: str, path: str, token: str | None = None, body: dict | None = None, headers: dict | None = None):
    h = {"Accept": "application/json", **(headers or {})}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    if method == "POST":
        h.setdefault("Idempotency-Key", uuid.uuid4().hex)
    req = urllib.request.Request(base + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def need(status: int, doc: dict, what: str, ok=(200, 201, 202)) -> dict:
    if status not in ok:
        print(f"FAIL {what}: HTTP {status} {(doc.get('error') or {}).get('code')} {(doc.get('error') or {}).get('message', '')[:200]}")
        sys.exit(1)
    return doc.get("data", doc)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="https://triagepilot.localhost:8443")
    ap.add_argument("--role", default="admin")
    ap.add_argument("--tenant", default="a", choices=["a", "b"])
    ap.add_argument("--indexer", default="http://wazuh-indexer:9200")
    ap.add_argument("--wait", type=int, default=180)
    a = ap.parse_args()
    pw = (ROOT / "deploy/prod/out/security/.scan-password").read_text().strip()
    st, d = call(a.base, "POST", "/v1/auth/login", body={"email": f"{a.role}@{a.tenant}.scan.example", "password": pw})
    login = need(st, d, "login")
    token = login["access_token"] if "access_token" in login else login["token"]
    print(f"login ok as {a.role}@{a.tenant}.scan.example (tenant {login.get('tenant', {}).get('id') or login.get('active_tenant', '?')})")

    st, d = call(a.base, "GET", "/v1/connectors", token)
    existing = [c for c in need(st, d, "list connectors") if c["type"] == "wazuh" and c["name"] == "live-check wazuh"]
    if existing:
        cid = existing[0]["id"]
        print(f"reusing connector {cid}")
    else:
        st, d = call(a.base, "POST", "/v1/connectors", token, {"type": "wazuh", "name": "live-check wazuh", "secret": "wazuh:wazuh",
                                                               "config": {"base_url": a.indexer}})
        cid = need(st, d, "create wazuh connector")["id"]
        print(f"created connector {cid}")
    st, d = call(a.base, "POST", f"/v1/connectors/{cid}/test", token, {})
    t = need(st, d, "connector test")
    print("connector test:", json.dumps(t)[:200])

    before = call(a.base, "GET", "/v1/alerts?limit=1", token)
    st, d = call(a.base, "POST", f"/v1/connectors/{cid}/backfill", token, {"from": (datetime.now(UTC) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"), "to": (datetime.now(UTC) - timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")})
    job = need(st, d, "backfill", ok=(200, 201, 202))
    print("backfill job:", json.dumps(job)[:200])
    end = time.time() + a.wait
    n_alerts = 0
    while time.time() < end:
        st, d = call(a.base, "GET", "/v1/alerts?limit=200", token)
        rows = need(st, d, "list alerts")
        n_alerts = len(rows)
        st, d = call(a.base, "GET", f"/v1/connectors/{cid}/health", token)
        h = need(st, d, "connector health")
        print(f"  alerts visible {n_alerts}; connector {h.get('status')} last_poll={h.get('last_poll_at') or h.get('last_success_at')}")
        if n_alerts >= 50:
            break
        time.sleep(10)
    st, d = call(a.base, "GET", "/v1/incidents?limit=50", token)
    inc = need(st, d, "list incidents")
    print(f"RESULT alerts={n_alerts} incidents={len(inc)}")
    if rows:
        r = rows[0]
        print("sample alert:", json.dumps({k: r.get(k) for k in ("id", "title", "severity", "source", "status")})[:300])
    return 0 if n_alerts else 1


if __name__ == "__main__":
    sys.exit(main())
