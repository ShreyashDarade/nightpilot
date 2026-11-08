"""SIEM connector end-to-end check against the running prod stack (profile siem + load-test overlay), over TLS via Caddy:

    Elastic detection alert (.alerts-security.alerts-default)  -> backend Elastic connector (/test, /poll)  -> TriagePilot alert
    replayed real telemetry (scripts/datasets/replay.py) in wazuh-indexer (wazuh-alerts-*) -> backend Wazuh connector (/test, /poll, /backfill) -> alert

Run inside the edge network with the API image (httpx available):
    docker run --rm --network tp-prod_edge -e SSL_CERT_FILE=/ca/root.crt -v <caddy-root.crt>:/ca/root.crt:ro \
      -v <secrets/loadtest_password>:/run/pw:ro -v <secrets/elastic_triagepilot_password>:/run/es_pw:ro \
      -v scripts/live_proofs/connector_e2e.py:/e2e.py:ro --entrypoint python tp-prod-api:local /e2e.py
Prints the raw evidence (API responses, trimmed; never a credential). Exit 1 on failure.
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx

B = os.environ.get("TP_PUBLIC_URL", "https://triagepilot.localhost:8443")
PW = open("/run/pw", encoding="utf-8").read().strip()
ES_PW = open("/run/es_pw", encoding="utf-8").read().strip()
TENANT = os.environ.get("TP_E2E_TENANT", "tnt_acme")
c = httpx.Client(timeout=180)  # the API ingests synchronously; a big first poll keeps it busy
fails = 0


def show(label: str, obj) -> None:  # noqa: ANN001
    text = json.dumps(obj, default=str)
    print(f"  {label}: {text[:900]}{' ...' if len(text) > 900 else ''}")


def res(ok: bool, msg: str) -> None:
    global fails
    fails += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'}  {msg}")


def idem() -> dict[str, str]:
    return {"Idempotency-Key": f"e2e-{uuid.uuid4().hex}"}


tok = c.post(f"{B}/v1/auth/login", json={"email": "admin+load@northstar.test", "password": PW}).json()["data"]["token"]
h = {"Authorization": f"Bearer {tok}"}
sw = c.post(f"{B}/v1/auth/switch-tenant", json={"tenant_id": TENANT}, headers=h).json()["data"]
h = {"Authorization": f"Bearer {sw['token']}"}
print(f"signed in as the tenant admin, tenant {TENANT}")


def connector(ctype: str, name: str, config: dict, secret: str) -> str:
    existing = [x for x in (c.get(f"{B}/v1/connectors", headers=h).json().get("data") or []) if x.get("name") == name]
    if existing:  # re-runs reuse the connector (its cursor), instead of re-reading the whole index
        cid = existing[0]["id"]
        print(f"  reusing connector {cid}")
        t = c.post(f"{B}/v1/connectors/{cid}/test", headers={**h, **idem()})
        res(t.status_code == 200 and (t.json().get("data") or {}).get("ok") is True, f"{ctype}: POST /test -> {t.status_code}")
        show("test", t.json().get("data"))
        return cid
    r = c.post(f"{B}/v1/connectors", json={"type": ctype, "name": name, "config": config, "secret": secret}, headers={**h, **idem()})
    res(r.status_code == 201, f"{ctype}: POST /v1/connectors -> {r.status_code}")
    data = r.json().get("data") or {}
    show("connector", {k: data.get(k) for k in ("id", "type", "name", "config", "secret_ref", "status")})
    cid = data["id"]
    t = c.post(f"{B}/v1/connectors/{cid}/test", headers={**h, **idem()})
    res(t.status_code == 200 and (t.json().get("data") or {}).get("ok") is True, f"{ctype}: POST /test -> {t.status_code}")
    show("test", t.json().get("data"))
    return cid


def wait_alert(ctype: str, cid: str, host: str, kick: str = "poll") -> dict | None:
    if kick == "poll":
        p = c.post(f"{B}/v1/connectors/{cid}/poll", headers={**h, **idem()})
        res(p.status_code == 202, f"{ctype}: POST /poll -> {p.status_code}")
    for _ in range(60):
        a = c.get(f"{B}/v1/alerts", params={"q": host, "limit": 5}, headers=h).json().get("data") or []
        if a:
            hl = c.get(f"{B}/v1/connectors/{cid}/health", headers=h).json().get("data")
            show("health", hl)
            return a[0]
        time.sleep(2)
    hl = c.get(f"{B}/v1/connectors/{cid}/health", headers=h).json().get("data")
    show("health (no alert yet)", hl)
    return None


def evidence(ctype: str, alert: dict) -> None:
    show("alert", {k: alert.get(k) for k in ("id", "title", "priority", "risk_score", "status", "source", "occurrence_count", "first_seen", "entities")})
    d = c.get(f"{B}/v1/alerts/{alert['id']}", headers=h).json().get("data") or {}
    ev = c.get(f"{B}/v1/alerts/{alert['id']}/events", headers=h).json().get("data") or []
    show("normalized event", ev[0] if ev else None)
    eids = d.get("evidence_ids") or [e for e in (d.get("evidence") or [])]
    ev_id = (eids[0]["id"] if eids and isinstance(eids[0], dict) else (eids[0] if eids else None))
    if ev_id:
        raw = c.get(f"{B}/v1/evidence/{ev_id}/raw", headers=h)
        show("raw payload (as received from the source)", raw.json().get("data") if raw.status_code == 200 else raw.status_code)
    res(bool(d.get("id")), f"{ctype}: alert detail retrievable ({d.get('title')!r}, priority {d.get('priority')}, score {d.get('risk_score')})")


print("\n== Elastic Security -> connector -> alert")
ecid = connector("elastic", "Elastic Security (stand-in)", {
    "base_url": "http://elasticsearch:9200", "api": "elasticsearch", "index": ".alerts-security.alerts-default", "auth": "basic",
    "poll_interval_s": 60}, f"triagepilot:{ES_PW}")
alert = wait_alert("elastic", ecid, "tp-elastic-ws-042")
res(alert is not None, "elastic: the detection alert became a TriagePilot alert")
if alert:
    evidence("elastic", alert)

print("\n== Wazuh manager -> Filebeat -> indexer -> connector -> alert")
wcid = connector("wazuh", "Wazuh (stand-in indexer)", {
    "base_url": "http://wazuh-indexer:9200", "index": "wazuh-alerts-*", "auth": "basic", "poll_interval_s": 60},
    "triagepilot:lab-indexer-without-auth")
# The alerts come from a REAL replay (scripts/datasets/replay.py: documents of OTRF Mordor / EVTX-ATTACK-SAMPLES telemetry in the wazuh-alerts index, each carrying
# replay.dataset and the dataset's own host name); nothing is injected here. The alert title names the dataset ("... from mordor:<set>" / "evtx:<set>"), so wait for one.
# Override the search text with TP_E2E_WAZUH_QUERY (for example a Mordor host name or a dataset name from the replay output).
WAZUH_QUERY = os.environ.get("TP_E2E_WAZUH_QUERY", "mordor:")
alert = wait_alert("wazuh", wcid, WAZUH_QUERY)
res(alert is not None, f"wazuh: a real replayed event ({WAZUH_QUERY!r}) became a TriagePilot alert")
if alert is None:
    print("  no replayed alert found: run `sh deploy/scan/stack.sh replay` first (it indexes the fetched datasets into wazuh-alerts-*), then re-run this check")
if alert:
    res(alert.get("source") == "wazuh", f"wazuh: the alert's source is the wazuh connector ({alert.get('source')!r})")
    evidence("wazuh", alert)

print("\n== Wazuh backfill (last 2 h)")
now = datetime.now(UTC)
bf = c.post(f"{B}/v1/connectors/{wcid}/backfill", json={"from": (now - timedelta(hours=2)).isoformat(), "to": now.isoformat()}, headers={**h, **idem()})
res(bf.status_code == 202, f"wazuh: POST /backfill -> {bf.status_code}")
job = (bf.json().get("data") or {})
for _ in range(60):
    j = c.get(f"{B}/v1/connector-jobs/{job.get('id')}", headers=h).json().get("data") or {}
    if j.get("status") in ("succeeded", "completed", "failed", "done"):
        break
    time.sleep(2)
show("backfill job", j)
res(j.get("status") in ("succeeded", "completed", "done"), f"wazuh: backfill finished ({j.get('status')})")
print(f"\nconnector e2e failures: {fails}")
sys.exit(1 if fails else 0)
