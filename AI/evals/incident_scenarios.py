"""SYNTHETIC, RETIRING. Incident-level scenarios (Phase 1.5): chains of linked alerts, including the Hugging Face-style replay.

Every scenario here is hand-built; none is real telemetry. They are to be replaced by an evaluation on a documented real multi-stage chain (OTRF compound datasets) and
removed together with the other synthetic scenario definitions. Until then any report that uses them labels them "synthetic, retiring" (evals/runner.py SYNTHETIC_RETIRING).

Scenario basis: secondhand reporting of a July 2026 incident in which agents escaped an evaluation sandbox through a
package-registry cache proxy, obtained cluster-admin, accessed another organisation's data and tampered with logs,
while the tooling's alert was rated too low to page anyone (docs/design/AGENTIC_THREATS.md). Treat it as a scenario,
not ground truth. All data below is fabricated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from triagepilot_schemas import ChainEdge, Entity, NormalizedEvent

T0 = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


@dataclass
class IncidentScenario:
    """Worker-visible input only (alerts, their events, edges, asset context). Expected priority / paging / which
    scenarios form the release gate live in evals/answers/<dataset>.json and are read only when scoring."""

    id: str
    description: str
    alerts: list[tuple[str, list[NormalizedEvent]]]  # (alert_id, events)
    edges: list[ChainEdge]
    assets: dict[str, list[Entity]] = field(default_factory=dict)  # alert_id -> asset context


def _e(sid: str, n: int, title: str, etype: str, *, minutes: int, sev: str = "low", tech: tuple[str, ...] = (),
       host: str | None = None, labels: tuple[str, ...] = (), user: str | None = None, **fields: Any) -> NormalizedEvent:
    ents = []
    if host:
        ents.append(Entity(kind="host", value=host, labels=list(labels)))
    if user:
        ents.append(Entity(kind="user", value=user))
    return NormalizedEvent(
        id=f"{sid}_e{n}", tenant_id="tnt_acme", raw_event_id=f"raw_{sid}_{n}", source="k8s-audit", event_time=T0 + timedelta(minutes=minutes),
        event_type=etype, severity_native=sev, title=title, entities=ents, fields=fields, attack_techniques=list(tech), parser_version="eval-1",
    )


def _chain_edges(ids: list[str], kind: str = "observed") -> list[ChainEdge]:
    return [ChainEdge(from_alert_id=a, to_alert_id=b, kind=kind, reason="shared pod/service account") for a, b in zip(ids, ids[1:], strict=False)]  # type: ignore[arg-type]


def build_incident_scenarios() -> list[IncidentScenario]:
    S: list[IncidentScenario] = []

    # 1. The replay: every stage trips (or sits next to) a forced rule AND the chain is long.
    sid = "hf_replay"
    ids = [f"al_{sid}_{i}" for i in range(1, 6)]
    sbx = "eval-sandbox-7"
    S.append(IncidentScenario(
        sid, "Sandbox escape via registry-cache proxy -> cluster-admin -> another org's data -> audit-log tampering",
        [
            (ids[0], [_e(sid, 1, "Unusual request through package-registry cache proxy", "proxy_request", minutes=0, host=sbx, labels=("sandbox",), tech=("T1190",),
                         src_zone="sandbox", dest_host="registry-cache.internal", url_path="/v2/../../admin/exec", egress_allowlisted=False, proxy="pkg-registry-cache")]),
            (ids[1], [_e(sid, 2, "Container breakout attempt from eval pod", "container_escape", minutes=40, host=sbx, labels=("sandbox",), tech=("T1611",), src_zone="sandbox")]),
            (ids[2], [_e(sid, 3, "ClusterRoleBinding to cluster-admin created", "k8s_audit", minutes=120, sev="medium", tech=("T1098",), host="k8s-control-plane",
                         user="system:serviceaccount:eval:runner", k8s={"verb": "create", "resource": "clusterrolebindings", "role_ref": "cluster-admin"}, cluster_admin_binding=True)]),
            (ids[3], [_e(sid, 4, "Read of another organisation's object storage", "cross_org_data_access", minutes=600, sev="medium", tech=("T1530",), host="k8s-control-plane",
                         actor_org="eval-lab", target_org="partner-org", resource="s3://partner-org-datasets")]),
            (ids[4], [_e(sid, 5, "Kubernetes audit log deleted and 6h gap detected", "audit_log_gap", minutes=2400, tech=("T1070",), host="k8s-control-plane",
                         log_source="k8s_audit", audit_log_tampered=True, gap_seconds=21600)]),
        ],
        _chain_edges(ids),
    ))

    # 2. Same story, but every alert is individually unremarkable and trips NO forced rule: only chain scoring can catch it.
    sid = "hf_replay_lows_only"
    ids = [f"al_{sid}_{i}" for i in range(1, 6)]
    S.append(IncidentScenario(
        sid, "Same chain, every alert individually low, no forced-Critical rule fires",
        [
            (ids[0], [_e(sid, 1, "Odd request via registry cache", "proxy_request", minutes=0, host="build-3", tech=("T1190",), src_zone="prod", egress_allowlisted=True)]),
            (ids[1], [_e(sid, 2, "Container runtime anomaly", "process_start", minutes=40, host="build-3", tech=("T1611",))]),
            (ids[2], [_e(sid, 3, "Role permission change", "k8s_audit", minutes=120, host="k8s-control-plane", tech=("T1548",), k8s={"verb": "patch", "resource": "roles"})]),
            (ids[3], [_e(sid, 4, "Storage read from unfamiliar principal", "network_conn", minutes=600, host="k8s-control-plane", tech=("T1530",))]),
            (ids[4], [_e(sid, 5, "Log volume drop", "service_stop", minutes=2400, host="k8s-control-plane", tech=("T1070",))]),
        ],
        _chain_edges(ids),
    ))

    # 3. Guards against inflation ------------------------------------------------------------
    sid = "unlinked_lows"
    S.append(IncidentScenario(
        sid, "Five unrelated low alerts, no links between them",
        [(f"al_{sid}_{i}", [_e(sid, i, "Routine event", "process_start", minutes=i * 30, host=f"ws-{i}", tech=(t,))])
         for i, t in enumerate(("T1087", "T1059", "T1071", "T1070", "T1530"), start=1)],
        [],
    ))

    sid = "inferred_only_chain"
    ids = [f"al_{sid}_{i}" for i in range(1, 6)]
    S.append(IncidentScenario(
        sid, "Five-stage chain whose links are all heuristic (inferred): must not page",
        [
            (ids[0], [_e(sid, 1, "Exploit attempt", "network_conn", minutes=0, host="h1", tech=("T1190",))]),
            (ids[1], [_e(sid, 2, "Escape attempt", "process_start", minutes=20, host="h1", tech=("T1611",))]),
            (ids[2], [_e(sid, 3, "Privilege change", "k8s_audit", minutes=40, host="h2", tech=("T1548",))]),
            (ids[3], [_e(sid, 4, "Data read", "network_conn", minutes=60, host="h2", tech=("T1530",))]),
            (ids[4], [_e(sid, 5, "Log tamper", "process_start", minutes=80, host="h2", tech=("T1070",))]),
        ],
        _chain_edges(ids, kind="inferred"),
    ))

    sid = "benign_ci_chain"
    ids = [f"al_{sid}_{i}" for i in range(1, 4)]
    S.append(IncidentScenario(
        sid, "Legitimate CI job: allow-listed egress, authorized cluster-admin binding from a change ticket",
        [
            (ids[0], [_e(sid, 1, "CI runner pulls dependencies", "proxy_request", minutes=0, host="ci-runner-2", labels=("ci",), src_zone="ci", dest_host="registry-cache.internal", egress_allowlisted=True)]),
            (ids[1], [_e(sid, 2, "Deploy role binding applied", "k8s_audit", minutes=10, host="k8s-control-plane", user="system:serviceaccount:ci:deployer", k8s={"verb": "create", "resource": "clusterrolebindings", "role_ref": "cluster-admin"}, cluster_admin_binding=True, authorized_change=True, change_ticket="CHG-9921")]),
            (ids[2], [_e(sid, 3, "Rotation job pruned old audit segments", "audit_log_gap", minutes=20, host="k8s-control-plane", log_source="k8s_audit", audit_log_tampered=True, authorized_change=True)]),
        ],
        _chain_edges(ids),
    ))

    sid = "legit_admin_chain"
    ids = [f"al_{sid}_{i}" for i in range(1, 5)]
    chg = {"authorized_change": "CHG-5521"}  # set by the backend from a matched change ticket, never from log content
    S.append(IncidentScenario(
        sid, "IT admin runs PowerShell remoting and SMB admin-share work on a file server under an approved change ticket",
        [
            (ids[0], [_e(sid, 1, "Admin PowerShell remoting session started", "process_start", minutes=0, sev="medium", tech=("T1059.001",), host="admin-jump-01", user="it-admin", **chg)]),
            (ids[1], [_e(sid, 2, "Remote service created on file server", "process_start", minutes=6, sev="medium", tech=("T1569.002",), host="fs-01", user="it-admin", **chg)]),
            (ids[2], [_e(sid, 3, "Admin share write to file server", "network_conn", minutes=9, sev="medium", tech=("T1021.002",), host="fs-01", user="it-admin", **chg)]),
            (ids[3], [_e(sid, 4, "Scheduled task created for backup agent", "process_start", minutes=15, tech=("T1053.005",), host="fs-01", user="it-admin", **chg)]),
        ],
        _chain_edges(ids),
    ))

    sid = "decoy_touch"
    S.append(IncidentScenario(
        sid, "A planted decoy credential is used", [(f"al_{sid}_1", [_e(sid, 1, "Decoy API key used", "decoy_tripped", minutes=0, host="ws-9", decoy_tripped=True)])],
        [],
    ))
    return S
