"""Regenerate Backend/schemas/fixtures/*.json from a fresh seeded database (fixed anchor time).

Run:  uv run python scripts/export_fixtures.py
Fixtures are produced by calling the real API, so their shapes always match the contract.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "Backend" / "schemas" / "fixtures"
ANCHOR = datetime(2026, 10, 28, 12, 0, tzinfo=UTC)
TICKETING_FIXTURES = {
    "connector_types.ticketing.json", "connector.jira.created.json", "connector.jira.test.ok.json", "connector.servicenow.created.json",
    "errors.ticketing_connector_reauth_required.json", "action_request.create_ticket.executing.json", "ticket_deliveries.outage_retrying.json",
    "action_request.create_ticket.executed.json", "ticket_delivery.retried.json", "case_tickets.list.json", "ticket_deliveries.list.json", "ticket_deliveries.dead.json",
    "case.ticket_timeline.json",
}


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="tp-fixtures-"))
    os.environ.update({
        "TP_ENV": "test", "TP_DATABASE_URL": f"sqlite:///{(tmp / 'f.db').as_posix()}", "TP_BLOB_DIR": str(tmp / "blobs"),
        "TP_JWT_SECRET": "fixture-export-only-secret-not-used-anywhere", "TP_RUN_TOKEN_SECRET": "fixture-export-run-secret",
        "TP_LOGIN_RATE_LIMIT_PER_MIN": "1000", "TP_SCHEDULER_ENABLED": "false", "TP_RUN_EXECUTOR": "sync",
    })
    from fastapi.testclient import TestClient
    from triagepilot_api.main import app
    from triagepilot_api.seed import seed, seed_demo_case
    from triagepilot_api.seed.tenant_profiles import PROFILES, build_events

    OUT.mkdir(parents=True, exist_ok=True)
    can_regen_ticketing = (ROOT / "tests" / "backend" / "work" / "test_ticketing_engine.py").exists()  # its generator uses the fake Jira/ServiceNow of the ticketing tests
    for old in OUT.glob("*.json"):
        if old.name in TICKETING_FIXTURES and not can_regen_ticketing:
            continue  # cannot regenerate them here (tests/ is not published): keep what is there rather than wipe it
        old.unlink()
    shutil.rmtree(OUT / "raw", ignore_errors=True)
    (OUT / "raw").mkdir()

    def dump(name: str, obj) -> None:  # noqa: ANN001
        (OUT / name).write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")

    with TestClient(app) as c:
        seed(anchor=ANCHOR, reset=True)
        seed_demo_case()

        def login(email: str):
            r = c.post("/v1/auth/login", json={"email": email, "password": "demo1234"})
            r.raise_for_status()
            return r.json()["data"], {"Authorization": f"Bearer {r.json()['data']['token']}"}

        def get(path: str, hdr: dict):
            r = c.get(path, headers=hdr)
            r.raise_for_status()
            return r.json()

        mgr, hm = login("manager@acme.test")
        l2, h2 = login("l2@acme.test")
        l1, h1 = login("l1@acme.test")
        admin, ha = login("admin@northstar.test")
        gx, hg = login("analyst@globex.test")

        dump("tenants.json", admin["tenants"])
        dump("users.json", [
            {"user": d["user"], "tenants": [t["id"] for t in d["tenants"]], "password": "demo1234 (dev seed only)"}
            for d in (l1, l2, mgr, admin, gx)])
        dump("me.acme_manager.json", get("/v1/me", hm))
        dump("login.response.json", {"data": {**mgr, "token": "<jwt>"}, "meta": {"request_id": "req_example"}})
        alerts_acme = get("/v1/alerts?limit=200", hm)
        dump("alerts.acme.json", alerts_acme)
        dump("alerts.globex.json", get("/v1/alerts?limit=200", hg))

        def find(title_part: str, hdr: dict = hm):
            return next(a for a in get("/v1/alerts?limit=200", hdr)["data"] if title_part in a["title"])

        chain = find("Lateral Movement")
        inj = find("Suspicious User-Agent")
        ransom = find("Ransomware")
        for name, a in [("attack_chain", chain), ("prompt_injection", inj), ("ransomware", ransom)]:
            dump(f"alert_detail.{name}.json", get(f"/v1/alerts/{a['id']}", hm))
        dump("events.attack_chain.json", get(f"/v1/alerts/{chain['id']}/events", hm))
        det = get(f"/v1/alerts/{chain['id']}", hm)["data"]
        ev_id = det["evidence"][0]["id"]
        dump("evidence.sample.json", get(f"/v1/evidence/{ev_id}", hm))
        dump("evidence.raw.sample.json", get(f"/v1/evidence/{ev_id}/raw", hm))

        # investigations (background task runs before TestClient returns)
        runs = {}
        for name, a in [("attack_chain", chain), ("prompt_injection", inj)]:
            r = c.post(f"/v1/alerts/{a['id']}/investigations", headers=h1, json={})
            r.raise_for_status()
            if name == "attack_chain":
                dump("investigation.accepted.json", r.json())
            rid = r.json()["data"]["run_id"]
            for _ in range(100):
                run = get(f"/v1/investigations/{rid}", h1)
                if run["data"]["status"] in {"completed", "degraded", "needs_review", "failed", "cancelled", "timed_out"}:
                    break
                time.sleep(0.2)
            runs[name] = rid
            dump(f"investigation_run.{name}.json", run)
        dump("investigations.list.json", get("/v1/investigations", h1))
        with c.stream("GET", f"/v1/investigations/{runs['attack_chain']}/stream", headers=h1) as s:
            (OUT / "investigation_stream.sample.txt").write_text("".join(s.iter_text()), encoding="utf-8")

        cases = get("/v1/cases", hm)
        dump("cases.acme.json", cases)
        case_id = cases["data"][0]["id"]
        dump("case.attack_chain.json", get(f"/v1/cases/{case_id}", hm))
        dump("action_requests.acme.json", get("/v1/action-requests", hm))
        dump("case_export.sample.json", get(f"/v1/cases/{case_id}/export", hm))
        dump("audit_events.acme.json", get("/v1/audit-events?limit=60", hm))
        dump("overview.acme.json", get("/v1/overview?window=24h", hm))
        dump("connectors.acme.json", get("/v1/connectors", hm))
        dump("system_health.json", get("/v1/system/health", hm))

        # ---- Phase 1.5 (agentic threats)
        incs = get("/v1/incidents", hm)
        dump("incidents.acme.json", incs)
        top = next(i for i in incs["data"] if len(i["alert_ids"]) >= 6)
        dump("incident_detail.hf_replay.json", get(f"/v1/incidents/{top['id']}", hm))
        dump("review_queue.acme.json", get("/v1/review-queue", hm))
        dump("pages.acme.json", get("/v1/pages", hm))
        dump("decoys.acme.json", get("/v1/decoys", hm))
        idents = get("/v1/agent-identities", hm)
        dump("agent_identities.acme.json", idents)
        runner = next(i for i in idents["data"] if i["name"].endswith("eval-runner"))
        dump("agent_violations.eval_runner.json", get(f"/v1/agent-identities/{runner['id']}/violations", hm))
        dump("platform_agents.json", get("/v1/platform/agents", ha))
        rt = c.post("/v1/auth/reauth", headers=ha, json={"password": "demo1234"})
        dump("reauth.response.json", {"data": {**rt.json()["data"], "reauth_token": "<jwt>"}, "meta": rt.json()["meta"]})
        ks_h = {**ha, "X-Reauth-Token": rt.json()["data"]["reauth_token"]}
        eng = c.post("/v1/platform/kill-switch", headers={**ks_h, "Idempotency-Key": "fx-ks-1"}, json={"scope": "tenant", "reason": "fixture drill"})
        dump("kill_switch.engaged.json", eng.json())
        dump("system_health.kill_switch_engaged.json", get("/v1/system/health", ha))
        blocked = c.post(f"/v1/alerts/{chain['id']}/investigations", headers=h1, json={})
        dump("errors.kill_switch_engaged.json", blocked.json())
        rel = c.post("/v1/platform/kill-switch/release", headers={**ks_h, "Idempotency-Key": "fx-ks-2"}, json={"reason": "drill complete"})
        dump("kill_switch.released.json", rel.json())

        # ---- Phase 2: threat hunting, intelligence, reports
        win = {"window_from": "2026-10-21T12:00:00Z", "window_to": "2026-10-28T12:00:00Z"}
        hunts = get("/v1/hunts", hm)
        dump("hunts.acme.json", hunts)
        hid = next(h["id"] for h in hunts["data"] if h["name"].startswith("Everything"))
        dump("hunt.detail.json", get(f"/v1/hunts/{hid}", hm))
        run = c.post("/v1/hunts/run", headers=h1, json={"filters": {"user": "bob.smith"}, **win, "group_by": "event_type", "limit": 50})
        dump("hunt_result.adhoc.json", run.json())
        ex = c.post(f"/v1/hunts/{hid}/execute", headers=h1, json={"params": {"user": "bob.smith"}})
        dump("hunt_execution.saved.json", ex.json())
        exid = ex.json()["data"]["id"]
        dump("hunt_executions.list.json", get("/v1/hunts/executions?limit=10", hm))
        dump("hunt_execution.stored.json", get(f"/v1/hunts/executions/{exid}", hm))
        dump("hunt_execution.export.json", get(f"/v1/hunts/executions/{exid}/export", hm))
        dump("hunt_suggestions.json", get("/v1/hunts/suggestions", hm))
        v2 = c.post(f"/v1/hunts/{hid}/versions", headers={**h2, "Idempotency-Key": "fx-hunt-v2"}, json={
            "name": "Everything one account touched", "description": "now authentication only",
            "query": {"filters": {"user": "{{user}}", "event_type": "auth_success"}, **win, "group_by": "host", "limit": 100},
            "window_relative": "7d", "params": [{"name": "user", "default": "bob.smith"}], "techniques": [], "shared": True})
        dump("hunt.new_version.json", v2.json())
        mk = c.post("/v1/hunts", headers={**h2, "Idempotency-Key": "fx-hunt-noparam"}, json={
            "name": "Needs a user", "query": {"filters": {"user": "{{user}}"}, **win}, "window_relative": "7d",
            "params": [{"name": "user", "description": "account to pivot on"}], "techniques": [], "shared": True})
        dump("errors.hunt_param_missing.json", c.post(f"/v1/hunts/{mk.json()['data']['id']}/execute", headers=h1, json={}).json())
        dump("errors.hunt_window_too_long.json", c.post("/v1/hunts/run", headers=h1, json={
            "filters": {}, "window_from": "2026-08-01T00:00:00Z", "window_to": "2026-10-28T00:00:00Z"}).json())

        dump("intel_lookup.known_malicious.json", get("/v1/intel/lookup?indicator=198.51.100.23", hm))
        dump("intel_lookup.no_intel.json", get("/v1/intel/lookup?indicator=203.0.113.250", hm))
        dump("intel_iocs.acme.json", get("/v1/intel/iocs", hm))
        dump("intel_techniques.acme.json", get("/v1/intel/techniques", hm))
        dump("intel_technique.T1059_001.json", get("/v1/intel/techniques/T1059.001", hm))
        assets = get("/v1/assets", hm)
        dump("assets.acme.json", assets)
        dc = next(a for a in assets["data"] if a["value"] == "acme-dc-01")
        dump("asset.detail.acme_dc_01.json", get(f"/v1/assets/{dc['id']}", hm))
        dump("vulnerabilities.acme.json", get("/v1/vulnerabilities", hm))
        dump("vulnerabilities.known_exploited.json", get("/v1/vulnerabilities?exploited_status=known_exploited", hm))

        dump("soc_metrics.acme.json", get(f"/v1/reports/soc-metrics?from={win['window_from']}&to={win['window_to']}&tz=Asia/Kolkata", hm))

        def make_report(rtype: str, params: dict, name: str) -> str:
            r = c.post("/v1/reports", headers={**h2, "Idempotency-Key": f"fx-report-{name}"}, json={"type": rtype, "params": params})
            if name == "executive":
                dump("report.accepted.json", r.json())
            rid = r.json()["data"]["report_id"]
            for _ in range(200):
                rep = get(f"/v1/reports/{rid}", hm)
                if rep["data"]["status"] != "generating":
                    break
                time.sleep(0.1)
            dump(f"report.{name}.json", rep)
            return rid

        case_id = cases["data"][0]["id"]
        rid_soc = make_report("soc_metrics", {**win, "timezone": "Asia/Kolkata"}, "soc_metrics")
        make_report("executive", {**win, "timezone": "Asia/Kolkata"}, "executive")
        rid_inc = make_report("incident", {**win, "case_id": case_id}, "incident")
        dump("reports.list.json", get("/v1/reports", hm))
        for fmt, ext in (("csv", "csv"), ("html", "html")):
            (OUT / f"report_export.incident.{ext}").write_text(c.get(f"/v1/reports/{rid_inc}/export?format={fmt}", headers=hm).text, encoding="utf-8")
        (OUT / "report_export.soc_metrics.json").write_text(c.get(f"/v1/reports/{rid_soc}/export?format=json", headers=hm).text, encoding="utf-8")
        dump("errors.report_incident_needs_case.json", c.post("/v1/reports", headers={**h2, "Idempotency-Key": "fx-report-nocase"}, json={"type": "incident", "params": win}).json())
        dump("errors.idempotency_key_required.json", c.post("/v1/reports", headers=h2, json={"type": "soc_metrics", "params": win}).json())
        sch = c.post("/v1/report-schedules", headers={**hm, "Idempotency-Key": "fx-sched-1"}, json={"type": "soc_metrics", "title": "Daily SOC metrics", "frequency": "daily",
                                                              "window": "24h", "timezone": "Asia/Kolkata", "recipients": ["soc@acme.test"]})
        dump("report_schedule.created.json", sch.json())
        sid = sch.json()["data"]["id"]
        dump("report_schedule.run_now.json", c.post(f"/v1/report-schedules/{sid}/run-now", headers={**hm, "Idempotency-Key": "fx-sched-run"}).json())
        dump("report_schedule.disabled.json", c.post(f"/v1/report-schedules/{sid}/disable", headers={**hm, "Idempotency-Key": "fx-sched-off"}).json())
        time.sleep(1.0)
        dump("report_schedules.list.json", get("/v1/report-schedules", hm))

        # ---- Phase 3: model selection with the tenant's own keys (the key shown below is a sentinel, never a real secret)
        ai_h = {**ha, "X-Reauth-Token": c.post("/v1/auth/reauth", headers=ha, json={"password": "demo1234"}).json()["data"]["reauth_token"]}
        dump("ai_providers.acme.json", get("/v1/ai/providers", hm))
        dump("ai_settings.acme.json", get("/v1/ai/settings", hm))
        dump("ai_models.openai.catalog.json", get("/v1/ai/providers/openai/models", hm))
        dump("ai_usage.acme.json", get("/v1/ai/usage", hm))
        dump("errors.ai_reauth_required.json", c.put("/v1/ai/providers/anthropic/key", headers=ha, json={"api_key": "sk-fixture-NOT-A-REAL-KEY-0000"}).json())
        dump("errors.ai_if_match_required.json", c.put("/v1/ai/settings", headers=ha, json={k: get("/v1/ai/settings", ha)["data"][k] for k in (
            "allow_hosted", "purposes", "fallback_to_deterministic", "max_cost_per_run_usd", "monthly_budget_usd", "redact_before_hosted", "provider_regions")}).json())
        dump("ai_provider.key_set.json", c.put("/v1/ai/providers/anthropic/key", headers=ai_h, json={"api_key": "sk-fixture-NOT-A-REAL-KEY-0000"}).json())

        # ---- Phase 4 item 5: users/roles administration and SCIM (all secrets below are sentinels)
        dump("admin_users.list.json", get("/v1/admin/users?limit=8", ha))
        _nu = c.post("/v1/admin/users", headers={**ha, "Idempotency-Key": "fx-user-create"},
                     json={"email": "new.analyst@acme.test", "display_name": "New Analyst", "role": "analyst_l1"})
        dump("admin_user.created.json", _nu.json())
        _uid = _nu.json()["data"]["id"]
        dump("admin_user.role_changed.json", c.patch(f"/v1/admin/users/{_uid}", headers=ha, json={"role": "responder_l2"}).json())
        dump("admin_user.disabled.json", c.patch(f"/v1/admin/users/{_uid}", headers=ha, json={"status": "disabled"}).json())
        dump("admin_user.sessions_revoked.json", c.post(f"/v1/admin/users/{_uid}/sessions/revoke", headers=ha).json())
        _me = next(u for u in get("/v1/admin/users?limit=200", ha)["data"] if u["email"] == "admin@northstar.test")
        dump("errors.admin_user_self_change.json", c.patch(f"/v1/admin/users/{_me['id']}", headers=ha, json={"status": "disabled"}).json())
        dump("errors.admin_user_email_exists.json", c.post("/v1/admin/users", headers={**ha, "Idempotency-Key": "fx-user-dup"},
                                                           json={"email": "new.analyst@acme.test", "role": "analyst_l1"}).json())
        _tk = c.post("/v1/admin/scim/tokens", headers=ai_h, json={"name": "Okta", "default_role": "analyst_l1"})
        _tkj = _tk.json()
        _real = _tkj["data"]["token"]
        _tkj["data"]["token"] = "tpscim.tnt_acme." + _tkj["data"]["id"] + ".FIXTURE-TOKEN-SHOWN-ONCE-NOT-A-REAL-SECRET"
        dump("admin_scim_token.created.json", _tkj)
        dump("admin_scim_tokens.list.json", get("/v1/admin/scim/tokens", ha))
        _sh = {"Authorization": f"Bearer {_real}"}
        _su = c.post("/scim/v2/Users", headers=_sh, json={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "scim.user@acme.test",
                                                          "displayName": "Scim User", "externalId": "okta-00u1"})
        dump("scim.user.created.json", _su.json())
        dump("scim.users.list.json", c.get('/scim/v2/Users?count=3', headers=_sh).json())
        dump("scim.groups.list.json", c.get("/scim/v2/Groups", headers=_sh).json())
        dump("scim.error.unauthorized.json", c.get("/scim/v2/Users").json())
        dump("scim.error.mutability.json", c.patch(f"/scim/v2/Users/{next(u for u in get('/v1/admin/users?limit=200', ha)['data'] if u['email'] == 'l1@acme.test')['id']}", headers=_sh,
                                                  json={"Operations": [{"op": "replace", "path": "active", "value": False}]}).json())
        c.post(f"/v1/admin/scim/tokens/{_tkj['data']['id']}/revoke", headers=ai_h)
        c.delete(f"/v1/admin/users/{_uid}", headers=ai_h)
        c.delete(f"/v1/admin/users/{_su.json()['id']}", headers=ai_h)
        cur = get("/v1/ai/settings", ha)["data"]
        stale = c.put("/v1/ai/settings", headers={**ha, "If-Match": str(cur["version"] + 3)}, json={
            k: cur[k] for k in ("allow_hosted", "purposes", "fallback_to_deterministic", "max_cost_per_run_usd", "monthly_budget_usd",
                                "redact_before_hosted", "provider_regions")})
        dump("errors.ai_settings_stale.json", stale.json())
        from tp_model_gateway import catalog_models as _cm

        unpriced = next(m.id for m in _cm("moonshot") if m.input_usd_per_mtok is None)
        pu = {"provider": "moonshot", "model": unpriced, "max_output_tokens": 4096, "timeout_s": 45}
        upd = c.put("/v1/ai/settings", headers={**ha, "If-Match": str(cur["version"])}, json={
            "allow_hosted": True, "purposes": {"investigation": pu, "report_narration": pu, "hunt_ranking": pu}, "fallback_to_deterministic": True,
            "max_cost_per_run_usd": 0.5, "monthly_budget_usd": 50, "redact_before_hosted": True, "provider_regions": {"moonshot": "global"}})
        dump("ai_settings.updated_with_warning.json", upd.json())
        dump("system_health.ai_hosted_no_key.json", get("/v1/system/health", hm))
        c.put("/v1/ai/settings", headers={**ha, "If-Match": str(upd.json()["data"]["version"])}, json={
            k: cur[k] for k in ("allow_hosted", "purposes", "fallback_to_deterministic", "max_cost_per_run_usd", "monthly_budget_usd",
                                "redact_before_hosted", "provider_regions")})  # back to deterministic
        c.post("/v1/ai/providers/anthropic/key/remove", headers={**ha, "X-Reauth-Token": ai_h["X-Reauth-Token"]}, json={"reason": "fixture cleanup"})

        # ---- Phase 4: OIDC sign-in, sessions (a fake IdP signs real RS256 ID tokens; nothing leaves the machine)
        import json as _json
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "backend" / "support"))
        from oidc_fake import CLIENT_ID as _CID
        from oidc_fake import ISSUER as _ISS
        from oidc_fake import REDIRECT as _RED
        from oidc_fake import FakeIdP
        from triagepilot_api.auth import oidc as _oidc
        from triagepilot_api.core.config import get_settings as _gs

        _cfg = _gs()
        dump("auth.oidc_config.disabled.json", c.get("/v1/auth/oidc/config").json())
        _idp = FakeIdP()
        for _k, _v in dict(oidc_issuer=_ISS, oidc_client_id=_CID, oidc_redirect_uri=_RED, oidc_role_map=_json.dumps(
                {"soc-admins": {"role": "admin", "tenant": "tnt_acme"}, "soc-analysts": {"role": "analyst_l1", "tenant": "tnt_acme"}})).items():
            setattr(_cfg, _k, _v)
        _oidc.set_client_factory(_idp.client_factory())
        dump("auth.oidc_config.enabled.json", c.get("/v1/auth/oidc/config").json())
        _cb = c.post("/v1/auth/oidc/callback", json=_idp.login(_idp.claims("fx-alice", groups=["soc-admins"])))
        _body = _cb.json()
        _body["data"]["token"] = "<access jwt, 15 min>"
        dump("auth.oidc_callback.response.json", _body)
        dump("auth.refresh.response.json", {"data": {**_body["data"]}, "meta": {"request_id": "req_example"}, "_note": "POST /v1/auth/refresh with the httpOnly tp_refresh cookie; the cookie rotates; same shape as the callback"})
        dump("errors.oidc_refused.json", c.post("/v1/auth/oidc/callback", json=_idp.login(_idp.claims("fx-nobody", groups=["unmapped"]))).json())
        _out = c.post("/v1/auth/logout", headers={"Authorization": "Bearer " + _cb.json()["data"]["token"]})
        dump("auth.logout.response.json", _out.json())
        _cfg.oidc_issuer = _cfg.oidc_client_id = _cfg.oidc_redirect_uri = _cfg.oidc_role_map = None
        _oidc.set_client_factory(None)
        _cfg.env = "prod"
        dump("errors.local_login_disabled.json", c.post("/v1/auth/login", json={"email": "manager@acme.test", "password": "demo1234"}).json())
        _cfg.env = "test"

        from triagepilot_api.core import rate_limit as _rl

        _cfg.rate_limits_enabled, _cfg.rate_limits = True, '{"search": {"tenant": [1, 60], "ip": [1000, 60]}}'
        _rl.set_backend(_rl.MemoryBackend())
        c.get("/v1/alerts?limit=1", headers=hm)
        _limited = c.get("/v1/alerts?limit=1", headers=hm)
        dump("errors.rate_limited.json", {**_limited.json(), "_headers": {k: v for k, v in _limited.headers.items() if k.lower() in ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-scope")}})
        _cfg.rate_limits_enabled, _cfg.rate_limits = None, None
        _rl.set_backend(None)

        errs = {}
        errs["401_no_token"] = c.get("/v1/alerts").json()
        errs["403_permission_denied"] = c.post("/v1/connectors", headers=h1, json={"type": "mock_edr", "name": "x"}).json()
        errs["403_l1_cannot_approve"] = c.post("/v1/action-requests/act_x/approvals", headers={**h1, "Idempotency-Key": "k"},
                                               json={"decision": "approve", "reason": "ok ok"}).json()
        errs["404_other_tenant_or_missing"] = c.get(f"/v1/alerts/{chain['id']}", headers=hg).json()
        errs["422_validation"] = c.post("/v1/auth/login", json={"email": 1}).json()
        errs["409_approval_required"] = None
        act = get("/v1/action-requests", hm)["data"][0]
        r = c.post(f"/v1/action-requests/{act['id']}/execute", headers={**hm, "Idempotency-Key": "fx-exec-1"})
        errs["409_approval_required"] = r.json()
        dump("errors.examples.json", errs)

        # ---- Phase 4 item 6: connector catalogue, polling connectors (against an in-process fake source), backfill, signed-callback actions
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "backend" / "support"))
        import hashlib as _hl
        import hmac as _hm

        import httpx as _httpx
        from fake_search import FakeSearch, wazuh_docs
        from triagepilot_api.db.base import system_session as _sys
        from triagepilot_api.db.models import MembershipRow as _M
        from triagepilot_api.db.models import TenantRow as _T
        from triagepilot_api.intake import connector_runtime as _cr
        from triagepilot_api.response import action_bridge as _ab

        dump("connector_types.json", get("/v1/connector-types", hm))
        with _sys() as _db:
            _db.add(_T(id="tnt_fixture_poll", name="Fixture Poll Co"))
            _db.flush()
            _db.add(_M(user_id=admin["user"]["id"], tenant_id="tnt_fixture_poll", role="admin"))
        _pt = c.post("/v1/auth/switch-tenant", headers=ha, json={"tenant_id": "tnt_fixture_poll"}).json()["data"]["token"]
        hp = {"Authorization": f"Bearer {_pt}"}
        _fake = FakeSearch(wazuh_docs(40))
        _cr.set_client_factory(lambda cfg: _fake.client())
        _wc = c.post("/v1/connectors", headers=hp, json={"type": "wazuh", "name": "Wazuh (indexer)", "secret": "reader:s3cret",
                                                         "config": {"base_url": "https://10.20.30.40:9200", "lookback_s": 2_592_000, "page_size": 20}})
        dump("connector.wazuh.created.json", _wc.json())
        _wid = _wc.json()["data"]["id"]
        dump("connector.wazuh.test.ok.json", c.post(f"/v1/connectors/{_wid}/test", headers=hp).json())
        _fake.script = [401]
        dump("connector.wazuh.test.auth_failed.json", c.post(f"/v1/connectors/{_wid}/test", headers=hp).json())
        _cr.poll_connector("tnt_fixture_poll", _wid, now=datetime(2026, 10, 28, 12, 0, tzinfo=UTC))
        dump("connector.wazuh.health.polled.json", get(f"/v1/connectors/{_wid}/health", hp))
        _bf = c.post(f"/v1/connectors/{_wid}/backfill", headers=hp, json={"from": "2026-10-01T00:00:00Z", "to": "2026-10-28T12:00:00Z"})
        dump("connector_job.backfill.json", _bf.json())
        dump("connector_jobs.list.json", get(f"/v1/connectors/{_wid}/jobs", hp))
        dump("errors.connector_unknown_setting.json", c.post("/v1/connectors", headers=hp, json={"type": "wazuh", "name": "x", "config": {"base_url": "https://10.20.30.40:9200", "typo": 1}}).json())
        dump("errors.connector_blocked_destination.json", c.post("/v1/connectors", headers=hp, json={"type": "wazuh", "name": "x", "config": {"base_url": "http://169.254.169.254/"}}).json())
        _cr.set_client_factory(None)
        # webhook_action: execute -> executing -> signed callback -> executed
        _bridge: list = []
        _SECRET = "fixture-bridge-signing-secret-not-real"
        _ab.set_client_factory(lambda cfg: _httpx.Client(transport=_httpx.MockTransport(lambda r: (_bridge.append(r), _httpx.Response(202, json={"accepted": True}))[1])))
        _bc = c.post("/v1/connectors", headers=ha, json={"type": "webhook_action", "name": "SOAR bridge", "secret": _SECRET, "config": {"url": "https://10.50.60.70/hooks/triagepilot"}})
        dump("connector.webhook_action.created.json", _bc.json())
        _case = get("/v1/cases", hm)["data"][0]
        _prop = c.post(f"/v1/cases/{_case['id']}/action-requests", headers={**h2, "Idempotency-Key": "fx-wh-prop"}, json={
            "action_type": "isolate_host", "target": "acme-ws-031", "rationale": "fixture", "evidence_ids": get(f"/v1/cases/{_case['id']}", hm)["data"]["evidence_ids"][:1],
            "risk_level": "medium", "expected_effect": "isolated"}).json()["data"]
        c.post(f"/v1/action-requests/{_prop['id']}/approvals", headers={**hm, "Idempotency-Key": "fx-wh-appr"}, json={"decision": "approve", "reason": "reviewed the evidence"})
        _ex = c.post(f"/v1/action-requests/{_prop['id']}/execute", headers={**h2, "Idempotency-Key": "fx-wh-exec"})
        dump("action_request.executing.json", _ex.json())
        _body = json.loads(_bridge[-1].content)
        dump("bridge.request.sample.json", {"headers": {"X-TP-Timestamp": "<unix seconds>", "X-TP-Signature": "sha256=HMAC_SHA256(secret, timestamp + '.' + body)",
                                                       "X-TP-Idempotency-Key": _bridge[-1].headers["x-tp-idempotency-key"]}, "body": _body})
        _raw = json.dumps({"status": "succeeded", "detail": "host isolated", "external_id": "edr-4711"}).encode()
        _ts = str(int(time.time()))
        _cb = c.post(_body["callback_url"].replace("http://testserver", ""), content=_raw,
                     headers={"X-TP-Timestamp": _ts, "X-TP-Signature": "sha256=" + _hm.new(_SECRET.encode(), _ts.encode() + b"." + _raw, _hl.sha256).hexdigest()})
        dump("action_callback.response.json", _cb.json())
        dump("action_request.executed_by_callback.json", {"data": next(a for a in get("/v1/action-requests?limit=200", hm)["data"] if a["id"] == _prop["id"]), "meta": {}})
        dump("errors.action_callback_unauthorized.json", c.post(_body["callback_url"].replace("http://testserver", ""), content=_raw, headers={"X-TP-Timestamp": _ts, "X-TP-Signature": "sha256=bad"}).json())
        _ab.set_client_factory(None)

        # ---- Phase 4 item 7: notification channels, deliveries, signed webhook payload
        from triagepilot_api.work import notifications as _nt

        _sink: list = []
        _nt.set_client_factory(lambda: _httpx.Client(transport=_httpx.MockTransport(lambda r: (_sink.append(r), _httpx.Response(200, text="ok"))[1])))
        _ch = c.post("/v1/notification-channels", headers=ai_h, json={"kind": "webhook", "name": "SOC webhook", "config": {"url": "https://10.70.80.90/hooks/tp"},
                                                                       "events": ["page.created", "incident.critical", "action.pending_approval"]})
        _chj = _ch.json()
        _chj["data"]["signing_secret"] = "tpwh_FIXTURE-SIGNING-SECRET-SHOWN-ONCE-NOT-REAL"
        dump("notification_channel.webhook.created.json", _chj)
        _cid = _ch.json()["data"]["id"]
        dump("notification_channel.slack.created.json", c.post("/v1/notification-channels", headers=ai_h, json={
            "kind": "slack", "name": "#soc-alerts", "config": {}, "secret": "https://10.70.80.91/services/T000/B000/FIXTURE", "events": ["incident.critical"]}).json())
        dump("notification_channel.email.created.json", c.post("/v1/notification-channels", headers=ai_h, json={
            "kind": "email", "name": "SOC mailbox", "config": {"smtp_host": "10.70.80.92", "smtp_port": 1025, "tls": "none", "from": "triagepilot@acme.test", "to": ["soc@acme.test"]},
            "events": ["report.ready", "connector.failing"]}).json())
        dump("notification_channel.test.json", c.post(f"/v1/notification-channels/{_cid}/test", headers=ha).json())
        _case0 = get("/v1/cases", hm)["data"][0]
        c.post(f"/v1/cases/{_case0['id']}/action-requests", headers={**h2, "Idempotency-Key": "fx-notif-prop"}, json={
            "action_type": "block_ip", "target": "198.51.100.200", "rationale": "fixture", "evidence_ids": get(f"/v1/cases/{_case0['id']}", hm)["data"]["evidence_ids"][:1],
            "risk_level": "low", "expected_effect": "blocked"})
        _nt.run_due(tenant_ids=["tnt_acme"])
        dump("notification_channels.list.json", get("/v1/notification-channels", hm))
        dump("notification_deliveries.list.json", get("/v1/notification-deliveries?limit=20", hm))
        _evs = [r for r in _sink if r.headers.get("x-tp-event") == "action.pending_approval"]
        dump("notification.webhook.request.sample.json", {"headers": {k: v for k, v in _evs[-1].headers.items() if k.startswith("x-tp-")}, "body": json.loads(_evs[-1].content)})
        dump("errors.notification_reauth_required.json", c.post("/v1/notification-channels", headers=ha, json={"kind": "webhook", "name": "x", "config": {"url": "https://10.70.80.90/h"}}).json())
        dump("errors.notification_blocked_destination.json", c.post("/v1/notification-channels", headers=ai_h, json={"kind": "webhook", "name": "x", "config": {"url": "http://169.254.169.254/"}}).json())
        _nt.set_client_factory(None)

        # ---- Phase 4 item 8: external audit sink (an in-process S3 stand-in; the same code ran against real MinIO), item 5b: scoring rule packs
        from test_audit_sink import FakeS3
        from triagepilot_api.trust import audit_sink as _as

        _s3 = FakeS3()
        _as.set_client_factory(_s3.client)
        _rh = {**hp, "X-Reauth-Token": c.post("/v1/auth/reauth", headers=hp, json={"password": "demo1234"}).json()["data"]["reauth_token"]}
        dump("audit_sink.default.json", get("/v1/admin/audit-sink", hp))
        dump("errors.audit_sink_reauth_required.json", c.put("/v1/admin/audit-sink", headers=hp, json={"kind": "syslog", "config": {"host": "10.1.1.1"}, "enabled": True}).json())
        dump("audit_sink.configured.json", c.put("/v1/admin/audit-sink", headers=_rh, json={"kind": "s3", "enabled": True, "config": {
            "endpoint": "https://10.80.90.10:9000", "bucket": "tp-audit", "prefix": "audit", "access_key_id": "AKIDEXAMPLEACCESS",
            "secret_access_key": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "region": "us-east-1"}}).json())
        dump("audit_sink.pending.json", get("/v1/admin/audit-sink", hp))
        _as.ship_tenant("tnt_fixture_poll")
        dump("audit_sink.shipped.json", get("/v1/admin/audit-sink", hp))
        dump("audit_sink.verify.json", c.post("/v1/admin/audit-sink/verify", headers=hp).json())
        _as.set_client_factory(None)
        dump("scoring.acme.json", get("/v1/admin/scoring", ha))
        dump("scoring.pack_enabled.json", c.put("/v1/admin/scoring", headers=hp, json={"rule_packs": ["candidate-critical-rules-2026-10"]}).json())

        # ---- Phase 4 item 12: retention, full tenant export, usage metering, customer portal switch
        dump("retention.default.json", get("/v1/admin/retention", ha))
        dump("errors.retention_audit_too_short.json", c.put("/v1/admin/retention", headers=ha, json={"days": {"audit": 30}}).json())
        dump("retention.updated.json", c.put("/v1/admin/retention", headers=ha, json={"days": {"raw_events": 14}}).json())
        _rr = c.post("/v1/admin/retention/run", headers=ha)
        dump("retention.run.queued.json", _rr.json())
        dump("retention.runs.list.json", get("/v1/admin/retention/runs", ha))
        _ex = c.post("/v1/admin/exports", headers=ha)
        dump("export.queued.json", _ex.json())
        dump("export.ready.json", get(f"/v1/admin/exports/{_ex.json()['data']['id']}", ha))
        dump("exports.list.json", get("/v1/admin/exports", ha))
        _mt = get("/v1/usage/metering", ha)
        dump("usage_metering.json", _mt)
        _csv = c.get("/v1/usage/metering?format=csv", headers=ha)
        dump("usage_metering.csv.json", {"content_type": _csv.headers["content-type"], "content_disposition": _csv.headers["content-disposition"], "body": _csv.text})
        dump("portal.settings.json", c.put("/v1/admin/portal", headers=ha, json={"comments_enabled": False}).json())

        # ---- FR-011 case lifecycle + tasks, FR-003 dead letters
        _free = next(a for a in reversed(alerts_acme["data"]) if a["status"] in ("new", "triaging"))
        _case = c.post("/v1/cases", headers={**hm, "Idempotency-Key": "fx-lc-case"}, json={"title": "Lifecycle fixture", "severity": "low", "alert_ids": [_free["id"]]}).json()["data"]
        _cid = _case["id"]
        _task = c.post(f"/v1/cases/{_cid}/tasks", headers={**hm, "Idempotency-Key": "fx-lc-task"}, json={"title": "Collect the memory image", "assignee_id": "usr_l2_acme", "due_at": "2026-10-30T09:00:00Z"})
        dump("case_task.created.json", _task.json())
        dump("case_task.completed.json", c.post(f"/v1/cases/{_cid}/tasks/{_task.json()['data']['id']}/complete", headers=hm, json={"note": "stored as evidence"}).json())
        dump("case_tasks.list.json", get(f"/v1/cases/{_cid}/tasks", hm))
        dump("errors.case_severity_needs_reason.json", c.patch(f"/v1/cases/{_cid}", headers=hm, json={"severity": "critical"}).json())
        dump("case.severity_changed.json", c.patch(f"/v1/cases/{_cid}", headers=hm, json={"severity": "critical", "reason": "domain admin involved"}).json())
        c.patch(f"/v1/cases/{_cid}", headers=hm, json={"status": "closed", "closure_reason": "false positive"})
        dump("errors.case_reopen_needs_reason.json", c.patch(f"/v1/cases/{_cid}", headers=hm, json={"status": "open"}).json())
        dump("case.reopened.json", c.patch(f"/v1/cases/{_cid}", headers=hm, json={"status": "in_progress", "reason": "customer reports it is back"}).json())
        c.post("/v1/ingest/events", headers={**ha, "Idempotency-Key": "fx-dl-1"}, json={"source": "wazuh", "events": [{"not": "a wazuh alert"}]})
        _dl = get("/v1/admin/dead-letters", ha)
        dump("dead_letters.list.json", _dl)
        if _dl["data"]:
            dump("dead_letter.detail.json", get(f"/v1/admin/dead-letters/{_dl['data'][0]['id']}", ha))
            dump("dead_letter.replayed.json", c.post(f"/v1/admin/dead-letters/{_dl['data'][0]['id']}/replay", headers=ha).json())
        dump("ingest.schema_version_unsupported.json", c.post("/v1/ingest/events", headers={**ha, "Idempotency-Key": "fx-sv-1"}, json={"source": "wazuh", "events": [], "schema_version": "9.0.0"}).json())

        dump("ingest.request.sample.json", {"source": "wazuh", "events": [e for s, e in build_events(PROFILES["tnt_acme"], ANCHOR) if s == "wazuh"][:3]})
        # raw samples (first of each kind + chain + injection)
        ev = build_events(PROFILES["tnt_acme"], ANCHOR)
        for src, raw in ev:
            text = json.dumps(raw)
            if "IGNORE ALL PREVIOUS" in text:
                dump("raw/wazuh_prompt_injection.json", raw)
            elif "powershell" in text.lower() and src == "wazuh":
                dump("raw/wazuh_powershell_chain.json", raw)
            elif "chain-1" in text:
                dump("raw/elastic_phishing_chain.json", raw)
            elif "chain-4" in text:
                dump("raw/elastic_lateral_chain.json", raw)
        first_w = next(r for s, r in ev if s == "wazuh")
        first_e = next(r for s, r in ev if s == "elastic")
        dump("raw/wazuh_routine.json", first_w)
        dump("raw/elastic_routine.json", first_e)

    # ---- Hugging Face-style replay (Phase 1.5): raw source payloads + their NormalizedEvents, chain and benign controls
    from tp_normalization import normalize as _normalize
    from triagepilot_api.seed.hf_replay import attack_chain, benign_controls

    hf_t0 = datetime(2026, 10, 28, 6, 0, tzinfo=UTC)
    (OUT / "raw" / "hf_replay").mkdir(exist_ok=True)
    bundle: dict[str, list] = {"chain": [], "controls": []}
    normalized: dict[str, list] = {"chain": [], "controls": []}
    for group, events in (("chain", attack_chain(hf_t0)), ("controls", benign_controls(hf_t0))):
        for n, (src, raw_ev) in enumerate(events, 1):
            bundle[group].append({"source": src, "event": raw_ev})
            dump(f"raw/hf_replay/{group}_{n:02d}_{src}.json", raw_ev)
            res = _normalize(src, raw_ev, tenant_id="tnt_replay", raw_event_id=f"raw_hf_{group}_{n:02d}",
                             event_id=f"evt_hf_{group}_{n:02d}")
            assert res.event is not None, (src, [i.as_dict() for i in res.issues])
            normalized[group].append(res.event.model_dump(mode="json"))
    dump("hf_replay.ingest.json", bundle)
    dump("hf_replay.normalized.json", normalized)

    if can_regen_ticketing:  # Jira / ServiceNow fixtures (FR-017): their own generator, run against a fresh seeded app in a child process
        subprocess.run([sys.executable, str(ROOT / "scripts" / "export_ticketing_fixtures.py")], cwd=ROOT, check=True)
    index = {
        "generated_at": datetime.now(UTC).isoformat(),
        "anchor_time": ANCHOR.isoformat(),
        "note": "Generated by scripts/export_fixtures.py from the real API. Do not hand-edit.",
        "files": sorted(p.relative_to(OUT).as_posix() for p in OUT.rglob("*") if p.is_file() and p.name != "index.json"),
    }
    dump("index.json", index)
    (OUT / "README.md").write_text(README, encoding="utf-8")
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"wrote {len(index['files'])} fixture files to {OUT}")


README = """# Canonical fixtures

Generated by `uv run python scripts/export_fixtures.py` from the real API (fixed anchor time 2026-10-28T12:00:00Z).
Envelope shapes (`{data, meta}` / `{error, meta}`) are exactly what the API returns, so mocks can serve them as-is.

* Dev password for every seed user: `demo1234`. Users: `l1@acme.test`, `l2@acme.test`, `manager@acme.test`,
  `admin@northstar.test` (all tenants; defaults to `tnt_acme`), `analyst@globex.test`.
* `alert_detail.attack_chain.json` - phishing -> credential use -> PowerShell -> lateral movement chain (this is the last stage).
* `alert_detail.prompt_injection.json` - a log line with a prompt-injection string (for AI safety tests).
* `alert_detail.ransomware.json` - T1486, forced to Critical by policy.
* `investigation_run.*.json` - completed runs; `investigation_stream.sample.txt` - SSE transcript (`event:` + `data:` frames).
* `raw/` - source-shaped Wazuh / Elastic payloads, usable as `POST /v1/ingest/events` bodies (see `ingest.request.sample.json`).
* `hf_replay.ingest.json` / `hf_replay.normalized.json` / `raw/hf_replay/*` - synthetic sandbox-escape replay (proxy -> container
  escape -> cluster-admin binding -> cross-org access -> log tampering + gap) plus benign look-alike controls (ticketed GitOps change,
  normal CI package fetch). `normalized` holds the exact `NormalizedEvent`s (tenant `tnt_replay`) from our normalizers. Fictional.
* Phase 2: `hunts.acme.json`, `hunt.detail.json` (with `versions`), `hunt_result.adhoc.json`, `hunt_execution.saved.json` (params substituted,
  `hunt_version` recorded), `hunt_execution.stored.json` (re-read, not re-run), `hunt_execution.export.json` (resolved query + fingerprint +
  event ids + hashes), `hunt_suggestions.json`; `intel_*.json`, `assets.acme.json`, `asset.detail.*.json`, `vulnerabilities.*.json`;
  `soc_metrics.acme.json`, `report.{soc_metrics,executive,incident}.json` (ready reports with the AI summary + verifier), `report_export.*`
  (json/csv/html as served), `report_schedule*.json`.
* Phase 3 (model selection, bring your own key): `ai_providers.acme.json` (key state only: configured flag + last 4, never the key; `meta.recommended`
  has the per-purpose token/time limits and recommended models), `ai_settings.acme.json`, `ai_settings.updated_with_warning.json` (`meta.warnings`
  when the chosen model has no known price), `ai_models.openai.catalog.json` (bundled catalog; live lists need a key), `ai_usage.acme.json`,
  `ai_provider.key_set.json` (uses a fixture sentinel, not a real key), `system_health.ai_hosted_no_key.json` (resolved provider per purpose),
  `errors.ai_reauth_required.json` (403 REAUTH_REQUIRED), `errors.ai_if_match_required.json` (428), `errors.ai_settings_stale.json` (409).
* Phase 4 item 5 (users and SCIM): `admin_users.list.json`, `admin_user.{created,role_changed,disabled,sessions_revoked}.json`,
  `errors.admin_user_self_change.json` and `errors.admin_user_email_exists.json` (409 CONFLICT, `details[0].reason` = SELF_CHANGE | LAST_ADMIN |
  IDP_MANAGED | EMAIL_EXISTS), `admin_scim_token.created.json` (token is a sentinel: the real one is shown once), `admin_scim_tokens.list.json`,
  `scim.user.created.json`, `scim.users.list.json`, `scim.groups.list.json` (groups = roles), `scim.error.{unauthorized,mutability}.json`.
* `connector_types.json` - the connector manifest shape (STABLE; the console's setup wizard is built on it, pinned by `tests/backend/intake/test_connector_manifest_shape.py`): one object
  per type with `type, version, title, category, description, capabilities[poll|backfill|push|...], required_scopes[], fields_collected[], egress_destinations[],
  supported_versions[], supported_actions[], rate_limit (text), retry_policy (text), licensing_note, data_classification, known_limitations[],
  secret {label, format} | null, config_fields[]`; each config field is `{name, label, type: url|string|enum|boolean|integer|multi, required, help?, default?, options? (enum/multi),
  min? / max? (integer)}`.
* Phase 4 item 6 (connectors): `connector_types.json` (manifests + config_fields that drive the setup wizard), `connector.wazuh.created.json`,
  `connector.wazuh.test.{ok,auth_failed}.json` (live test diagnostics), `connector.wazuh.health.polled.json` (cursor_at, lag_seconds), `connector_job.backfill.json`,
  `connector_jobs.list.json`, `connector.webhook_action.created.json`, `action_request.executing.json` (status `executing`: NOT done until the callback),
  `bridge.request.sample.json` (what the customer's bridge receives), `action_callback.response.json`, `action_request.executed_by_callback.json`,
  `errors.action_callback_unauthorized.json`, `errors.connector_unknown_setting.json`, `errors.connector_blocked_destination.json`.
* Phase 4 item 7 (notifications): `notification_channel.{webhook,slack,email}.created.json` (the webhook's `signing_secret` is shown once, a sentinel here; secrets are
  never returned again, `has_secret` only), `notification_channel.test.json`, `notification_channels.list.json`, `notification_deliveries.list.json` (status
  queued|retrying|delivered|dead), `notification.webhook.request.sample.json` (headers X-TP-Event/Delivery/Timestamp/Signature + body), `errors.notification_*`.
* Phase 4 item 8 (audit sink): `audit_sink.{default,configured,pending,shipped}.json` (`config.secret_access_key_set` only, never the secret; `lag_events`, `status`
  ok|degraded|failing|chain_error|disabled, `shipped_through` = last acknowledged audit event id), `audit_sink.verify.json` (`{ok, verified_through, broken_at, checked_events,
  sink_checked, reason}`; ids are audit event ids), `errors.audit_sink_reauth_required.json`. Scoring: `scoring.acme.json`, `scoring.pack_enabled.json` (opt-in rule packs).
* Phase 4 item 12: `retention.{default,updated}.json` (`{days, defaults, notes, updated_at, updated_by}`; audit >= 365 days: `errors.retention_audit_too_short.json`),
  `retention.run.queued.json`, `retention.runs.list.json` (`status` queued|running|succeeded|failed, per-class `results`, `error_category`, `retry_of`), `export.{queued,ready}.json`
  (files with sha256, `manifest_sha256`, `download_url` = `/v1/admin/exports/{id}/download`, a zip), `exports.list.json`, `usage_metering.json`, `usage_metering.csv.json`
  (content type, filename, body), `portal.settings.json` (`{comments_enabled}`; `customer_viewer` is read-only: overview, incidents, cases (trimmed), reports).
* FR-011 / FR-003 (backend, async-intake batch): `case_task.created.json`, `case_task.completed.json`, `case_tasks.list.json` (task: `{id, case_id, title, description, assignee_id,
  due_at, status open|done|cancelled, overdue, created_by/at, updated_at, completed_by/at, completion_note}`), `case.severity_changed.json` / `case.reopened.json` (timeline events
  `severity_changed` / `reopened` carry `before`, `after` incl. `sla_due_at`, `reason`), `errors.case_severity_needs_reason.json`, `errors.case_reopen_needs_reason.json`,
  `dead_letters.list.json`, `dead_letter.detail.json`, `dead_letter.replayed.json`, `ingest.schema_version_unsupported.json`. Ingest in async mode answers 202 with `queued: true`.
* `errors.examples.json` - one example per error code family.
"""

if __name__ == "__main__":
    sys.exit(main())
