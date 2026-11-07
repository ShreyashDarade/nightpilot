"""Write the ticketing fixtures into Backend/schemas/fixtures from the REAL API (fake Jira/ServiceNow behind the outbox). Called by scripts/export_fixtures.py (as a child
process, after its own files are written); can also be run alone.

Run from the repo root with tests/backend on sys.path and the patched schema (Connector.type incl. jira/servicenow) importable.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

ROOT = Path.cwd()
OUT = ROOT / "Backend" / "schemas" / "fixtures"
sys.path.insert(0, str(ROOT / "tests" / "backend" / "support"))
tmp = Path(tempfile.mkdtemp(prefix="tp-tkfix-"))
os.environ.update({
    "TP_ENV": "test", "TP_DATABASE_URL": f"sqlite:///{(tmp / 'f.db').as_posix()}", "TP_BLOB_DIR": str(tmp / "blobs"),
    "TP_JWT_SECRET": "fixture-export-only-secret-not-used-anywhere-0123456789", "TP_RUN_TOKEN_SECRET": "fixture-export-run-secret-0123456789abcdef",
    "TP_LOGIN_RATE_LIMIT_PER_MIN": "1000", "TP_SCHEDULER_ENABLED": "false", "TP_RUN_EXECUTOR": "sync",
    "TP_SECRETS_KEY": "fixture-export-secrets-master-key-0123456789abcdef0123",
})

from datetime import UTC, datetime  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402
from test_ticketing_engine import FakeJira, FakeServiceNow, client_for  # noqa: E402
from tp_telemetry import utcnow  # noqa: E402
from triagepilot_api.main import app  # noqa: E402
from triagepilot_api.seed import seed, seed_demo_case  # noqa: E402
from triagepilot_api.work import ticketing as tr  # noqa: E402

ANCHOR = datetime(2026, 10, 28, 12, 0, tzinfo=UTC)
JIRA_SENTINEL = "soc-bot@acme.example:FIXTURE-SENTINEL-not-a-real-token"
SN_SENTINEL = "tp.integration:FIXTURE-SENTINEL-not-a-real-password"


def dump(name: str, obj) -> None:  # noqa: ANN001
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    assert "SENTINEL" not in text, name
    (OUT / name).write_text(text, encoding="utf-8")
    print("wrote", name)


with TestClient(app) as c:
    seed(anchor=ANCHOR, reset=True)
    seed_demo_case()
    jira, sn = FakeJira(secret=JIRA_SENTINEL), FakeServiceNow(secret=SN_SENTINEL)
    tr.set_client_factory(lambda cfg: client_for(jira if "atlassian" in cfg.get("base_url", "") else sn))

    def login(email):
        r = c.post("/v1/auth/login", json={"email": email, "password": "demo1234"})
        r.raise_for_status()
        return {"Authorization": f"Bearer {r.json()['data']['token']}"}

    admin, mgr, l2 = login("admin@northstar.test"), login("manager@acme.test"), login("l2@acme.test")
    tok = c.post("/v1/auth/reauth", headers=admin, json={"password": "demo1234"}).json()["data"]["reauth_token"]
    ra = {**admin, "X-Reauth-Token": tok}

    types = c.get("/v1/connector-types", headers=mgr).json()
    types["data"] = [t for t in types["data"] if t["type"] in ("jira", "servicenow")]
    dump("connector_types.ticketing.json", types)

    r = c.post("/v1/connectors", headers=ra, json={"type": "jira", "name": "Acme SOC Jira", "secret": JIRA_SENTINEL,
                                                     "config": {"base_url": "https://acme-test.atlassian.net", "project_key": "SEC", "close_transition": "Done"}})
    r.raise_for_status()
    dump("connector.jira.created.json", r.json())
    jid = r.json()["data"]["id"]
    dump("connector.jira.test.ok.json", c.post(f"/v1/connectors/{jid}/test", headers=admin).json())
    r = c.post("/v1/connectors", headers=ra, json={"type": "servicenow", "name": "Acme ServiceNow", "secret": SN_SENTINEL,
                                                     "config": {"base_url": "https://acme-test.service-now.com", "min_severity": "critical", "resolve_on_close": True}})
    r.raise_for_status()
    dump("connector.servicenow.created.json", r.json())
    r = c.post("/v1/connectors", headers=admin, json={"type": "jira", "name": "x", "secret": JIRA_SENTINEL, "config": {"base_url": "https://acme-test.atlassian.net"}})
    dump("errors.ticketing_connector_reauth_required.json", r.json())

    def case(sev, title):
        r = c.post("/v1/cases", headers={**mgr, "Idempotency-Key": title}, json={"title": title, "severity": sev, "alert_ids": []})
        r.raise_for_status()
        return r.json()["data"]["id"]

    t0 = utcnow()
    # 1) critical case: Jira 503 then created; ServiceNow created at once; later an update comment
    c1 = case("critical", "Ransomware precursor on acme-dc-01")
    jira.script = [503]
    tr.run_due(t0, tenant_ids=["tnt_acme"])
    tr.run_due(t0 + timedelta(seconds=31), tenant_ids=["tnt_acme"])
    c.patch(f"/v1/cases/{c1}", headers=mgr, json={"status": "in_progress"})
    tr.run_due(t0 + timedelta(seconds=32), tenant_ids=["tnt_acme"])
    # 2) high case: Jira rate limited (Retry-After 120) and still retrying
    c2 = case("high", "Impossible travel for j.doe")
    jira.script = [(429, 120)]
    tr.run_due(t0 + timedelta(seconds=40), tenant_ids=["tnt_acme"])
    # 3) create_ticket action during an outage -> executing (accepted, not dropped)
    c3 = case("low", "Phishing report from finance")
    p = c.post(f"/v1/cases/{c3}/action-requests", headers={**l2, "Idempotency-Key": "fx-p"}, json={
        "action_type": "create_ticket", "target": "SOC triage queue", "rationale": "track remediation with IT", "evidence_ids": [], "risk_level": "low",
        "expected_effect": "a Jira issue for IT"}).json()["data"]
    c.post(f"/v1/action-requests/{p['id']}/approvals", headers={**mgr, "Idempotency-Key": "fx-a"}, json={"decision": "approve", "reason": "needed for IT follow-up"})
    jira.down = True
    dump("action_request.create_ticket.executing.json", c.post(f"/v1/action-requests/{p['id']}/execute", headers={**l2, "Idempotency-Key": "fx-e"}).json())
    tr.run_due(t0 + timedelta(seconds=50), tenant_ids=["tnt_acme"])
    dump("ticket_deliveries.outage_retrying.json", c.get(f"/v1/ticket-deliveries?case_id={c3}", headers=mgr).json())
    jira.down = False
    tr.run_due(t0 + timedelta(seconds=50 + 31), tenant_ids=["tnt_acme"])
    acts = c.get("/v1/action-requests?limit=200", headers=mgr).json()
    dump("action_request.create_ticket.executed.json", {"data": next(a for a in acts["data"] if a["id"] == p["id"]), "meta": acts["meta"]})
    # 4) a dead delivery (credential revoked on the Jira side) and its admin retry
    c4 = case("critical", "Service account added to Domain Admins")
    jira.secret = "revoked:FIXTURE-SENTINEL-other"
    tr.run_due(t0 + timedelta(seconds=90), tenant_ids=["tnt_acme"])
    dead = next(d for d in c.get(f"/v1/ticket-deliveries?case_id={c4}", headers=mgr).json()["data"] if d["connector_id"] == jid)
    jira.secret = JIRA_SENTINEL
    dump("ticket_delivery.retried.json", c.post(f"/v1/ticket-deliveries/{dead['id']}/retry", headers=admin).json())
    tr.run_due(t0 + timedelta(seconds=95), tenant_ids=["tnt_acme"])

    dump("case_tickets.list.json", c.get(f"/v1/cases/{c1}/tickets", headers=mgr).json())
    dump("ticket_deliveries.list.json", c.get("/v1/ticket-deliveries?limit=50", headers=mgr).json())
    dead_only = c.get("/v1/ticket-deliveries?status=dead", headers=mgr).json()
    if not dead_only["data"]:  # the retry above succeeded: show a dead row from a permanently refused credential instead
        jira.secret = "revoked:FIXTURE-SENTINEL-other"
        c5 = case("critical", "Mailbox forwarding rule to external domain")
        tr.run_due(t0 + timedelta(seconds=120), tenant_ids=["tnt_acme"])
        dead_only = c.get("/v1/ticket-deliveries?status=dead", headers=mgr).json()
    dump("ticket_deliveries.dead.json", dead_only)
    case_view = c.get(f"/v1/cases/{c1}", headers=mgr).json()
    case_view["data"]["timeline"] = [e for e in case_view["data"]["timeline"] if e["event_type"].startswith("ticket_") or e["event_type"] == "created"]
    dump("case.ticket_timeline.json", case_view)
    tr.set_client_factory(None)
