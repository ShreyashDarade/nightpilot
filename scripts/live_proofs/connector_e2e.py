"""SIEM connector end-to-end check against the running prod stack (profile siem + load-test overlay + scan overlay), over TLS via Caddy.
It signs in as the scan tenant's admin (admin@a.scan.example, tenant tnt_scan_a, created by deploy/scan/scan_seed.py; there is no seed in this stack), with the shared
scan password. TP_E2E_TENANT selects another tenant the admin belongs to:

    Elastic detection alert (.alerts-security.alerts-default)  -> backend Elastic connector (/test, /poll)  -> TriagePilot alert
    replayed real telemetry (scripts/datasets/replay.py) in wazuh-indexer (wazuh-alerts-*) -> backend Wazuh connector (/test, /poll, /backfill) -> alert

Run inside the edge network with the API image (httpx available):
    docker run --rm --network tp-prod_edge -e SSL_CERT_FILE=/ca/root.crt -v <caddy-root.crt>:/ca/root.crt:ro \
      -v <deploy/prod/out/security/.scan-password>:/run/pw:ro -v <secrets/elastic_triagepilot_password>:/run/es_pw:ro \
      -v <deploy/prod/out/wazuh/indexer-ca.pem>:/run/wazuh_ca.pem:ro -v <deploy/prod/secrets/wazuh_indexer_reader_password>:/run/wazuh_pw:ro \
      -v scripts/live_proofs/connector_e2e.py:/e2e.py:ro --entrypoint python tp-prod-api:local /e2e.py
The Wazuh stand-in connector is configured like the healthy ones of scripts/live_proofs/api_live_check.py (stage tls): https://wazuh-indexer:9200, the pinned indexer CA (config ca_pem),
the read-only account tp-reader and its password from /run/wazuh_pw (the stack's indexer runs with the security plugin). No secret or certificate is printed.
"Became an alert" is proven for THIS run only: the connector's own accounting (the backfill job: fetched, accepted, duplicates) must show that it ingested NEW documents, and the alert shown must
have evidence RECEIVED after this run started. Documents an earlier connector already stored count as duplicates and prove nothing, so such a run FAILS instead of passing on an old alert.
The stand-ins it leaves behind are named "... (stand-in)"; they are reused, and repaired when their test fails, on the next run.
Env: TP_E2E_EMAIL, TP_E2E_TENANT, TP_E2E_WAZUH_QUERY, TP_E2E_WAZUH_WINDOW_H (default 24), TP_E2E_ELASTIC_WINDOW_H (default 168), TP_E2E_WAZUH_CA_FILE / TP_E2E_WAZUH_PW_FILE.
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
WZ_PW = open(os.environ.get("TP_E2E_WAZUH_PW_FILE", "/run/wazuh_pw"), encoding="utf-8").read().strip()  # the read-only indexer account tp-reader
WZ_CA = open(os.environ.get("TP_E2E_WAZUH_CA_FILE", "/run/wazuh_ca.pem"), encoding="utf-8").read()  # the indexer's private CA (a public certificate)
RUN_START = datetime.now(UTC)
TENANT = os.environ.get("TP_E2E_TENANT", "tnt_scan_a")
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


tok = c.post(f"{B}/v1/auth/login", json={"email": os.environ.get("TP_E2E_EMAIL", "admin@a.scan.example"), "password": PW}).json()["data"]["token"]
h = {"Authorization": f"Bearer {tok}"}
sw = c.post(f"{B}/v1/auth/switch-tenant", json={"tenant_id": TENANT}, headers=h).json()["data"]
h = {"Authorization": f"Bearer {sw['token']}"}
print(f"signed in as the tenant admin, tenant {TENANT}")


def reauth_headers() -> dict[str, str]:
    r = c.post(f"{B}/v1/auth/reauth", json={"password": PW}, headers=h)
    return {"X-Reauth-Token": r.json()["data"]["reauth_token"]} if r.status_code == 200 else {}


def tested_ok(cid: str, ctype: str, attempts: int = 3) -> bool:
    """POST /test; the source can be slow on a loaded lab host, so a failed test is repeated (every attempt is printed, and the check passes only if one answered ok)."""
    for n in range(1, attempts + 1):
        t = c.post(f"{B}/v1/connectors/{cid}/test", headers={**h, **idem()})
        data = t.json().get("data") or {}
        show(f"test (attempt {n})", {**data, "_http": t.status_code})
        if t.status_code == 200 and data.get("ok") is True:
            res(True, f"{ctype}: POST /test -> ok" + (f" (after {n} attempts)" if n > 1 else ""))
            return True
        if n < attempts:
            time.sleep(5)
    res(False, f"{ctype}: POST /test -> not ok after {attempts} attempt(s)")
    return False


def connector(ctype: str, name: str, config: dict, secret: str) -> str:
    """Create the stand-in, or reuse it by name; a reused one whose test fails is repaired (config merged, secret rotated, both re-authenticated) and tested again."""
    shown = lambda cfg: {k: v for k, v in cfg.items() if k != "ca_pem"}  # noqa: E731 - never echo the certificate
    existing = [x for x in (c.get(f"{B}/v1/connectors", headers=h).json().get("data") or []) if x.get("name") == name]
    if existing:
        cid = existing[0]["id"]
        print(f"  reusing connector {cid} ({name})")
        t = c.post(f"{B}/v1/connectors/{cid}/test", headers={**h, **idem()})
        if t.status_code == 200 and (t.json().get("data") or {}).get("ok") is True:
            res(True, f"{ctype}: reused connector passes POST /test")
            return cid
        print("  the reused connector does not pass its test: repairing its settings and secret")
        r = c.patch(f"{B}/v1/connectors/{cid}", json={"config": config}, headers={**h, **reauth_headers(), **idem()})
        res(r.status_code == 200, f"{ctype}: PATCH config -> {r.status_code}")
        r = c.post(f"{B}/v1/connectors/{cid}/rotate-secret", json={"secret": secret}, headers={**h, **reauth_headers(), **idem()})
        res(r.status_code == 200, f"{ctype}: POST rotate-secret -> {r.status_code}")
        tested_ok(cid, ctype)
        return cid
    r = c.post(f"{B}/v1/connectors", json={"type": ctype, "name": name, "config": config, "secret": secret}, headers={**h, **reauth_headers(), **idem()})
    res(r.status_code == 201, f"{ctype}: POST /v1/connectors -> {r.status_code}")
    data = r.json().get("data") or {}
    show("connector", {"id": data.get("id"), "type": data.get("type"), "name": data.get("name"), "config": shown(data.get("config") or {}), "status": data.get("status")})
    cid = data["id"]
    tested_ok(cid, ctype)
    return cid


def received_after_start(alert: dict) -> str | None:
    """When the alert's evidence was received by TriagePilot, if that was after this run started (the ingest time, not the event time)."""
    d = c.get(f"{B}/v1/alerts/{alert['id']}", headers=h).json().get("data") or {}
    for e in d.get("evidence_ids") or d.get("evidence") or []:
        ev_id = e["id"] if isinstance(e, dict) else e
        raw = c.get(f"{B}/v1/evidence/{ev_id}/raw", headers=h)
        at = (raw.json().get("data") or {}).get("received_at") if raw.status_code == 200 else None
        if at and datetime.fromisoformat(at.replace("Z", "+00:00")) >= RUN_START:
            return at
    return None


def backfill(ctype: str, cid: str, hours: int) -> dict:
    """Backfill the last `hours` and wait for the job. Its progress is THIS connector's own accounting of this run: fetched, accepted (new), duplicates (already stored by anyone)."""
    now = datetime.now(UTC)
    bf = c.post(f"{B}/v1/connectors/{cid}/backfill", json={"from": (now - timedelta(hours=hours)).isoformat(), "to": now.isoformat()}, headers={**h, **idem()})
    res(bf.status_code == 202, f"{ctype}: POST /backfill (last {hours} h) -> {bf.status_code}")
    job = bf.json().get("data") or {}
    j: dict = {}
    for _ in range(300):  # up to 10 minutes: a large window is paged
        j = c.get(f"{B}/v1/connector-jobs/{job.get('id')}", headers=h).json().get("data") or {}
        if j.get("status") in ("succeeded", "completed", "failed", "done"):
            break
        time.sleep(2)
    show("backfill job", j)
    res(j.get("status") in ("succeeded", "completed", "done"), f"{ctype}: backfill finished ({j.get('status')})")
    return j.get("progress") or {}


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


def alert_from_this_run(ctype: str, query: str, progress: dict) -> dict | None:
    """The alert that THIS run's ingestion produced: the job must have ACCEPTED documents, and the alert's evidence must have been received after the run started."""
    accepted, dup, fetched = int(progress.get("accepted") or 0), int(progress.get("duplicates") or 0), int(progress.get("fetched") or 0)
    print(f"  {ctype}: this connector fetched {fetched} document(s) in this run: {accepted} new, {dup} already stored")
    if accepted == 0:
        print(f"  nothing new was ingested by this run ({dup} duplicate(s) of documents an earlier connector stored, {fetched} fetched): no alert from THIS run to show")
        return None
    for a in c.get(f"{B}/v1/alerts", params={"q": query, "limit": 50}, headers=h).json().get("data") or []:
        at = received_after_start(a)
        if at:
            print(f"  alert {a['id']}: evidence received {at}, after the run started {RUN_START.isoformat()}")
            return a
    print(f"  no alert matching {query!r} has evidence received after this run started")
    return None


print(f"run started {RUN_START.isoformat()}")

print("\n== Elastic Security -> connector -> alert")
ecid = connector("elastic", "Elastic Security (stand-in)", {
    "base_url": "http://elasticsearch:9200", "api": "elasticsearch", "index": ".alerts-security.alerts-default", "auth": "basic",
    "poll_interval_s": 60}, f"triagepilot:{ES_PW}")
# A new connector's cursor starts after the newest alert already in the index, so a plain poll finds nothing: the backfill over the window reads the lab alert
# (elastic-setup writes ONE hand-written alert, host tp-elastic-ws-042 / rule tp-demo-powershell-enc: invented, disclosed in the README) and also proves backfill.
p = c.post(f"{B}/v1/connectors/{ecid}/poll", headers={**h, **idem()})
res(p.status_code == 202, f"elastic: POST /poll -> {p.status_code}")
prog = backfill("elastic", ecid, int(os.environ.get("TP_E2E_ELASTIC_WINDOW_H", "168")))
alert = alert_from_this_run("elastic", "tp-elastic-ws-042", prog)
res(alert is not None, "elastic: the detection alert became a TriagePilot alert (created by this run)")
if alert:
    evidence("elastic", alert)

print("\n== Wazuh manager -> Filebeat -> indexer -> connector -> alert")
wcid = connector("wazuh", "Wazuh (stand-in indexer)", {
    "base_url": "https://wazuh-indexer:9200", "index": "wazuh-alerts-*", "auth": "basic", "poll_interval_s": 60, "ca_pem": WZ_CA},
    f"tp-reader:{WZ_PW}")
# The alerts come from a REAL replay (scripts/datasets/replay.py: documents of OTRF Mordor / EVTX-ATTACK-SAMPLES telemetry in the wazuh-alerts index, each carrying
# replay.dataset and the dataset's own host name); nothing is injected here. The alert title names the dataset ("... from mordor:<set>" / "evtx:<set>"), so match on it.
# Override the search text with TP_E2E_WAZUH_QUERY (for example a Mordor host name or a dataset name from the replay output).
WAZUH_QUERY = os.environ.get("TP_E2E_WAZUH_QUERY", "mordor:")
p = c.post(f"{B}/v1/connectors/{wcid}/poll", headers={**h, **idem()})
res(p.status_code == 202, f"wazuh: POST /poll -> {p.status_code}")
prog = backfill("wazuh", wcid, int(os.environ.get("TP_E2E_WAZUH_WINDOW_H", "24")))
alert = alert_from_this_run("wazuh", WAZUH_QUERY, prog)
res(alert is not None, f"wazuh: a real replayed event ({WAZUH_QUERY!r}) became a TriagePilot alert (created by this run)")
if alert is None:
    print("  none from this run: `sh deploy/scan/stack.sh replay` indexes the fetched datasets into wazuh-alerts-*; re-run with a window that covers them (TP_E2E_WAZUH_WINDOW_H)")
if alert:
    res(alert.get("source") == "wazuh", f"wazuh: the alert's source is the wazuh connector ({alert.get('source')!r})")
    evidence("wazuh", alert)

print(f"\nconnector e2e failures: {fails}")
sys.exit(1 if fails else 0)
