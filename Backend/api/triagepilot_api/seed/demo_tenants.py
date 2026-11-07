"""Dev seed: 2 tenants + MSSP parent, one account per tenant x role (ROLE_ACCOUNTS), ~40 alerts per tenant, connectors, assets, runbooks.

Refuses to run when TP_ENV=prod. Idempotent unless ``reset=True``. Passwords are the documented dev
password (see docs/contracts/api.md); they are hashed on write and never logged.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from tp_authz import hash_password
from tp_telemetry import utcnow

from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import Base, get_engine, system_session, tenant_session
from triagepilot_api.db.models import (
    AgentIdentityRow,
    AssetRow,
    ConnectorRow,
    DecoyRow,
    HuntRow,
    HuntVersionRow,
    KnowledgeDocRow,
    MembershipRow,
    ReportScheduleRow,
    TenantRow,
    UserRow,
    VulnerabilityRow,
)
from triagepilot_api.intake.ingest_service import ingest_batch
from triagepilot_api.intake.pipeline import SeqIds
from triagepilot_api.seed.hf_replay import attack_chain
from triagepilot_api.seed.tenant_profiles import PROFILES, build_events
from triagepilot_api.seed.vulnerabilities import HUNTS, VULNS

log = logging.getLogger("triagepilot.seed")
DEV_PASSWORD = "demo1234"  # documented dev-only credential (api.md); hashed before storage

TENANTS = [
    ("tnt_acme", "Acme Retail", "tnt_northstar"),
    ("tnt_globex", "Globex Health", "tnt_northstar"),
    ("tnt_northstar", "Northstar MSSP", None),
]
# id, email, name, role-by-tenant, default tenant
USERS = [
    ("usr_l1_acme", "l1@acme.test", "Priya Nair (L1)", {"tnt_acme": "analyst_l1"}, "tnt_acme"),
    ("usr_l2_acme", "l2@acme.test", "Marcus Webb (L2)", {"tnt_acme": "responder_l2"}, "tnt_acme"),
    ("usr_mgr_acme", "manager@acme.test", "Elena Duarte (SOC Manager)", {"tnt_acme": "soc_manager"}, "tnt_acme"),
    ("usr_admin_northstar", "admin@northstar.test", "Sam Okafor (MSSP Admin)",
     {"tnt_acme": "admin", "tnt_globex": "admin", "tnt_northstar": "admin"}, "tnt_acme"),
    ("usr_analyst_globex", "analyst@globex.test", "Tara Lindqvist (L1)", {"tnt_globex": "analyst_l1"}, "tnt_globex"),
    # additive demo accounts so Globex can run the propose/approve flow with separation of duties
    ("usr_l2_globex", "l2@globex.test", "Joon Park (L2)", {"tnt_globex": "responder_l2"}, "tnt_globex"),
    ("usr_mgr_globex", "manager@globex.test", "Ines Moreau (SOC Manager)", {"tnt_globex": "soc_manager"}, "tnt_globex"),
    # read-only roles, so the console's role gating and the customer portal can be exercised against the real API. The portal has no per-user scope: a customer_viewer
    # sees their tenant's cases (comments are the tenant policy `portal_comments`, off by default).
    ("usr_auditor_acme", "auditor@acme.test", "Kim Aalto (Auditor)", {"tnt_acme": "auditor"}, "tnt_acme"),
    ("usr_customer_acme", "customer@acme.test", "Riya Shah (Acme customer)", {"tnt_acme": "customer_viewer"}, "tnt_acme"),
    # the full tenant x role grid: every tenant has one account per role (and admin@northstar.test is the MSSP operator over all three), so a
    # cross-tenant test always has a same-role counterpart in the other tenant. Own-tenant admins, auditor and viewer for Globex are additive.
    ("usr_admin_acme", "admin@acme.test", "Noor Haddad (Acme Admin)", {"tnt_acme": "admin"}, "tnt_acme"),
    ("usr_admin_globex", "admin@globex.test", "Lars Eriksen (Globex Admin)", {"tnt_globex": "admin"}, "tnt_globex"),
    ("usr_auditor_globex", "auditor@globex.test", "Mina Sato (Globex Auditor)", {"tnt_globex": "auditor"}, "tnt_globex"),
    ("usr_customer_globex", "customer@globex.test", "Omar Reyes (Globex customer)", {"tnt_globex": "customer_viewer"}, "tnt_globex"),
]
# (tenant, role) -> the seeded account that holds ONLY that role in ONLY that tenant. Roles use the product names the roadmap uses
# (viewer = customer_viewer, analyst = analyst_l1, responder = responder_l2, manager = soc_manager); `auditor` is the sixth, read-only audit role.
ROLE_ACCOUNTS: dict[tuple[str, str], str] = {
    ("tnt_acme", "viewer"): "customer@acme.test", ("tnt_acme", "analyst"): "l1@acme.test", ("tnt_acme", "responder"): "l2@acme.test",
    ("tnt_acme", "manager"): "manager@acme.test", ("tnt_acme", "admin"): "admin@acme.test", ("tnt_acme", "auditor"): "auditor@acme.test",
    ("tnt_globex", "viewer"): "customer@globex.test", ("tnt_globex", "analyst"): "analyst@globex.test", ("tnt_globex", "responder"): "l2@globex.test",
    ("tnt_globex", "manager"): "manager@globex.test", ("tnt_globex", "admin"): "admin@globex.test", ("tnt_globex", "auditor"): "auditor@globex.test",
}
ROLE_NAMES = {"viewer": "customer_viewer", "analyst": "analyst_l1", "responder": "responder_l2", "manager": "soc_manager", "admin": "admin", "auditor": "auditor"}
_FALLBACK_RUNBOOKS = [
    ("rb_phishing", "Phishing and credential harvesting response", "Verify the clicked URL and recipient, reset credentials for "
     "the affected user, review sign-ins from unusual geolocations, search for the same URL across mailboxes, then isolate the "
     "workstation if PowerShell or lateral movement follows. Techniques: T1566 T1078 T1059.001."),
    ("rb_powershell", "Suspicious PowerShell execution triage", "Decode the encoded command, check the parent process, look "
     "for download cradles and outbound connections, correlate with authentication events. Techniques: T1059.001."),
    ("rb_bruteforce", "Brute force and credential stuffing triage", "Check source reputation, success after failures, "
     "lockout policy and whether the account is privileged. Techniques: T1110."),
]


def _runbooks() -> list[dict]:
    try:
        from tp_retrieval import load_sample_runbooks  # type: ignore[import-not-found]

        return [{"id": d.id, "tenant_id": d.tenant_id, "title": d.title, "text": d.text, "kind": d.kind,
                 "metadata": dict(d.metadata)} for d in load_sample_runbooks()]
    except Exception:  # noqa: BLE001
        return [{"id": i, "tenant_id": "global", "title": t, "text": x, "kind": "runbook", "metadata": {"source": "seed"}}
                for i, t, x in _FALLBACK_RUNBOOKS]


def create_schema_if_needed() -> None:
    """Dev/test convenience when Alembic has not been run (SQLite). Postgres must use migrations."""
    engine = get_engine()
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine)


def seed(anchor: datetime | None = None, reset: bool = False, history: bool = True) -> dict[str, int]:
    settings = get_settings()
    if settings.env == "prod":
        raise RuntimeError("refusing to seed demo data in prod")
    create_schema_if_needed()
    anchor = (anchor or utcnow()).astimezone(UTC).replace(second=0, microsecond=0)
    with system_session() as db:
        have = db.execute(select(TenantRow.id)).first()
        if have and not reset:
            log.info("seed skipped: data already present")
            return {}
        if have and reset:
            _wipe(db)
        for tid, name, parent in TENANTS:
            db.add(TenantRow(id=tid, name=name, parent_id=parent))
        pw = hash_password(DEV_PASSWORD)
        for uid, email, name, _roles, default in USERS:
            db.add(UserRow(id=uid, email=email, display_name=name, password_hash=pw, default_tenant_id=default,
                           is_platform=(email == "admin@northstar.test")))  # the platform operator (MSSP parent admin)
        db.flush()
        for uid, _e, _n, roles, _d in USERS:
            for tid, role in roles.items():
                db.add(MembershipRow(user_id=uid, tenant_id=tid, role=role))
    with tenant_session("global") as db:  # shared corpus: RLS only lets the 'global' scope write these rows
        for d in _runbooks():
            db.merge(KnowledgeDocRow(id=d["id"], tenant_id="global", title=d["title"], text=d["text"], kind=d["kind"],
                                     doc_metadata=d["metadata"], text_sha256=hashlib.sha256(d["text"].encode("utf-8")).hexdigest(), created_by="system:seed", created_at=utcnow()))
    counts: dict[str, int] = {}
    ids = SeqIds()
    for tid, profile in PROFILES.items():
        with tenant_session(tid) as db:
            now = utcnow()
            for host, crit, labels in profile.hosts:
                db.add(AssetRow(id=f"as_{profile.short}_{host}", tenant_id=tid, kind="host", value=host, criticality=crit,
                                labels=labels, owner=f"it-{profile.short}@{profile.domain}", source="cmdb", updated_at=now))
            for user, crit in profile.users:
                db.add(AssetRow(id=f"as_{profile.short}_{user}", tenant_id=tid, kind="user", value=user, criticality=crit,
                                labels=["service-account"] if user.startswith("svc-") else ["employee"],
                                owner=None, source="idp", updated_at=now))
            for ctype, cname in [("wazuh", f"Wazuh ({profile.short})"), ("elastic", f"Elastic Security ({profile.short})"),
                                 ("threat_intel", "Offline IOC sample feed")]:
                db.add(ConnectorRow(
                    id=f"con_{profile.short}_{ctype}", tenant_id=tid, type=ctype, name=cname,
                    secret_ref=f"secret://{tid}/{ctype}" if ctype in {"wazuh", "elastic"} else None,
                    config={"base_url": f"https://{ctype}.{profile.domain}", "poll_enabled": False} if ctype in {"wazuh", "elastic"} else {},  # demo data is pushed, never polled
                    health={"status": "healthy"}, created_at=now,
                ))
            for host, cve, cvss, exploited, patch, days, summary in VULNS[tid]:
                db.add(VulnerabilityRow(id=f"vul_{profile.short}_{cve.lower()}_{host}"[:64], tenant_id=tid, cve_id=cve,
                                        asset_id=f"as_{profile.short}_{host}", cvss=cvss, exploited_status=exploited, patch_state=patch,
                                        observed_at=anchor - timedelta(days=days), summary=summary))
            for n, (name, desc, query, rel, params, techs) in enumerate(HUNTS, 1):
                hid = f"hunt_{profile.short}_{n:02d}"
                db.add(HuntRow(id=hid, tenant_id=tid, name=name, shared=True, created_by="usr_l2_acme" if tid == "tnt_acme" else "usr_admin_northstar",
                               created_at=now, current_version=1))
                db.add(HuntVersionRow(tenant_id=tid, hunt_id=hid, version=1, name=name, description=desc,
                                      query={**query, "window_from": (anchor - timedelta(days=7)).isoformat(), "window_to": anchor.isoformat()},
                                      window_relative=rel, params=params, techniques=techs,
                                      updated_by="usr_l2_acme" if tid == "tnt_acme" else "usr_admin_northstar", updated_at=now))
            from triagepilot_api.investigations import ai_service

            ai_service.store_settings(db, ai_service.default_settings(tid, now=now).model_copy(update={"updated_by": "system:seed"}))
            if tid == "tnt_acme":
                db.add(ReportScheduleRow(id="sch_acme_weekly", tenant_id=tid, type="executive", title="Weekly executive summary",
                                         frequency="weekly", window="7d", timezone="Asia/Kolkata", recipients=["soc-leads@acme.test"],
                                         enabled=True, next_run_at=anchor + timedelta(days=3), created_by="usr_mgr_acme", created_at=now))
            if tid == "tnt_acme":  # registered agents + a decoy so the agentic screens have data
                for name, kind, owner, purpose, scopes in [
                    ("system:serviceaccount:eval-sandbox:eval-runner", "service_account", "ml-platform@acme.test",
                     "Runs model evaluations in the sandbox namespace",
                     ["egress:models.internal", "k8s:get:*", "k8s:list:*", "k8s:watch:*"]),
                    ("ci-release-bot", "ci_token", "release-eng@acme.test", "Builds and publishes release artifacts",
                     ["egress:pkg-registry-cache.internal", "aws:s3:GetObject", "aws:s3:PutObject"]),
                ]:
                    db.add(AgentIdentityRow(id=f"agt_acme_{kind}_{len(name)}", tenant_id=tid, name=name, kind=kind, owner=owner,
                                            declared_purpose=purpose, allowed_scopes=scopes, status="ok", created_at=now,
                                            aliases=["arn:aws:iam::111111111111:role/eval-runner"] if name.endswith("eval-runner") else []))
                db.add(DecoyRow(id="dcy_acme_0001", tenant_id=tid, kind="api_key", name="decoy-aws-deploy-key",
                                placement="eval-sandbox/configmap/deploy-secrets", marker="tp-decoy-apikey-0123456789abcdef",
                                status="armed", created_by="usr_admin_northstar", created_at=now))
                db.flush()
    if history:  # ~14 days of triaged/closed alerts, cases, actions and investigations through the real API (simulated clock)
        from triagepilot_api.seed.history import seed_history

        seed_history(anchor)
    for tid, profile in PROFILES.items():
        with tenant_session(tid) as db:
            events = build_events(profile, anchor)
            n_alerts = 0
            for source in ("wazuh", "elastic"):
                batch = [e for s, e in events if s == source]
                res = ingest_batch(db, tenant_id=tid, actor="system:seed", source=source, events=batch, ingest_key=f"seed-{source}",
                                   correlation_id="seed", source_ip=None, ids=ids)
                assert not res["rejected"], res["rejected"]
                n_alerts += res["accepted"]
            if tid == "tnt_acme":  # Hugging Face-style sandbox-escape replay (synthetic): drives incidents, pages, scope violations
                chain = attack_chain(anchor - timedelta(hours=5))
                for source in ("proxy", "falco", "k8s_audit", "cloudtrail", "log_pipeline"):
                    batch = [e for s, e in chain if s == source]
                    res = ingest_batch(db, tenant_id=tid, actor="system:seed", source=source, events=batch,
                                       ingest_key=f"seed-hf-{source}", correlation_id="seed", source_ip=None, ids=ids)
                    assert not res["rejected"], res["rejected"]
                    n_alerts += res["accepted"]
            counts[tid] = n_alerts
    return counts


def _wipe(db) -> None:  # noqa: ANN001
    from triagepilot_api.db import models as m

    for tbl in reversed(Base.metadata.sorted_tables):
        if tbl.name in {m.AuditEventRow.__tablename__, m.CaseEventRow.__tablename__}:
            db.execute(tbl.delete().execution_options(synchronize_session=False))
        else:
            db.execute(delete(tbl))


def seed_demo_case() -> None:
    """Escalate each tenant's attack chain to a case; propose a (still pending) isolate action in acme."""
    from fastapi.testclient import TestClient

    from triagepilot_api.core.config import get_settings
    from triagepilot_api.main import app

    get_settings().run_executor = "sync"  # seeding runs inline; the dev server restores the pool on its own start
    client = TestClient(app)
    for email, tenant, propose in [("l2@acme.test", "tnt_acme", True), ("analyst@globex.test", "tnt_globex", False)]:
        r = client.post("/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
        r.raise_for_status()
        hdr = {"Authorization": f"Bearer {r.json()['data']['token']}"}
        alerts = client.get("/v1/alerts?limit=200", headers=hdr).json()["data"]
        chain = [a for a in alerts if set(a["attack_techniques"]) & {"T1566.002", "T1078", "T1059.001", "T1021.002"}]
        profile = PROFILES[tenant]
        ids = []  # chain alerts = those whose entities include the victim user/host
        for a in chain:
            d = client.get(f"/v1/alerts/{a['id']}", headers=hdr).json()["data"]
            vals = {e["value"] for e in d["entities"]}
            if profile.victim_user in vals or profile.victim_host in vals:
                ids.append(a["id"])
        if not ids:
            continue
        c = client.post("/v1/cases", headers={**hdr, "Idempotency-Key": f"seed-case-{tenant}"}, json={
            "title": f"Phishing-led intrusion: {profile.victim_user} / {profile.victim_host}", "severity": "critical",
            "alert_ids": ids, "tags": ["phishing", "lateral-movement", "seed"]})
        c.raise_for_status()
        case = c.json()["data"]
        client.post(f"/v1/cases/{case['id']}/comments", headers=hdr,
                    json={"body": "Chain looks like credential phishing followed by encoded PowerShell and SMB lateral movement."})
        if propose:
            ev = case["evidence_ids"][:3]
            r2 = client.post(f"/v1/cases/{case['id']}/action-requests", headers={**hdr, "Idempotency-Key": f"seed-act-{tenant}"},
                             json={"action_type": "isolate_host", "target": profile.victim_host,
                                   "rationale": "Encoded PowerShell with download cradle followed by SMB admin-share access.",
                                   "evidence_ids": ev, "risk_level": "medium",
                                   "expected_effect": f"{profile.victim_host} is cut off from the network except the EDR channel.",
                                   "rollback": "Release isolation from the EDR console."})
            r2.raise_for_status()


_ = timedelta
