"""SYNTHETIC, RETIRING. Replay of the backend's Hugging Face-style fixtures (Backend/schemas/fixtures/hf_replay.normalized.json).
That file is git-ignored (not published): in a clean checkout it is absent and the two hf_fixture gates are reported as SKIPPED by evals.runner, never as passed.

The fixtures are NOT real telemetry: their generator (Backend/api/.../seed/hf_replay.py) calls them a fictional "synthetic recreation", and they are to be retired together with it.
What is real here is the code path: the events are the backend's NormalizedEvents as its k8s-audit / proxy / falco / cloudtrail / log-pipeline normalizers produce them from
the fictional raw records (unlike evals/incident_scenarios.py, which hand-writes the events with its own field names). Each event is treated as its own alert (as the
backend's pipeline does), edges come from the backend's own correlation rules (`triagepilot.correlation.correlate`), and the
connected components become incidents, so any correlation gap the backend has shows up here instead of being hidden.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from itertools import combinations
from pathlib import Path
from typing import Any

from triagepilot.correlation.rules import AlertFacts, correlate
from triagepilot.risk_engine import DEFAULT_POLICY, score, score_incident
from triagepilot_schemas import (
    ChainEdge,
    IncidentAlertInput,
    IncidentInputs,
    IncidentScore,
    NormalizedEvent,
    ScoreResult,
)
from triagepilot_schemas import ScoreInputs as _ScoreInputs

FIXTURE = Path(__file__).resolve().parents[2] / "Backend" / "schemas" / "fixtures" / "hf_replay.normalized.json"


@dataclass
class FixtureIncident:
    alert_ids: list[str]
    score: IncidentScore
    chain_alert_ids: list[str]  # members that come from the replay chain (vs the benign controls)
    member_priorities: dict[str, str] = field(default_factory=dict)


def fixtures_available() -> bool:
    return FIXTURE.exists()


def load_events() -> tuple[list[NormalizedEvent], list[NormalizedEvent]]:
    d = json.loads(FIXTURE.read_text("utf-8"))
    d = d.get("data", d)
    return [NormalizedEvent.model_validate(e) for e in d["chain"]], [NormalizedEvent.model_validate(e) for e in d["controls"]]


def _facts(ev: NormalizedEvent) -> AlertFacts:
    def by(kind: str) -> set[str]:
        return {e.value if kind == "ip" else e.value.lower() for e in ev.entities if e.kind == kind}

    return AlertFacts(
        id=ev.id, tenant_id=ev.tenant_id, first_seen=ev.event_time, last_seen=ev.event_time, hosts=by("host"), users=by("user"),
        ips=by("ip"), domains=by("domain"), hashes=by("file_hash"), techniques=set(ev.attack_techniques), rule_keys={ev.id},
    )


def build_edges(events: list[NormalizedEvent], extra_edges: list[ChainEdge] | None = None) -> list[ChainEdge]:
    facts = {e.id: _facts(e) for e in events}
    seen: dict[frozenset[str], ChainEdge] = {}
    for a, b in combinations(events, 2):
        for link in correlate(facts[a.id], [facts[b.id]]):
            key = frozenset((a.id, b.id))
            kind = "observed" if link.provenance == "observed" else "inferred"
            prev = seen.get(key)
            if prev is None or (prev.kind == "inferred" and kind == "observed"):
                seen[key] = ChainEdge(from_alert_id=a.id, to_alert_id=b.id, kind=kind, reason="; ".join(link.reasons))  # type: ignore[arg-type]
    return [*seen.values(), *(extra_edges or [])]


def components(ids: list[str], edges: list[ChainEdge]) -> list[list[str]]:
    parent = {i: i for i in ids}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for e in edges:
        if e.from_alert_id in parent and e.to_alert_id in parent:
            parent[find(e.from_alert_id)] = find(e.to_alert_id)
    groups: dict[str, list[str]] = {}
    for i in ids:
        groups.setdefault(find(i), []).append(i)
    return [sorted(g) for g in groups.values()]


def replay(*, include_controls: bool = True, extra_edges: list[ChainEdge] | None = None) -> tuple[list[FixtureIncident], list[ChainEdge], dict[str, ScoreResult]]:
    chain, controls = load_events()
    events = [*chain, *(controls if include_controls else [])]
    chain_ids = {e.id for e in chain}
    results = {e.id: score(_ScoreInputs(tenant_id=e.tenant_id, alert_id=e.id, events=[e]), DEFAULT_POLICY, computed_at=e.event_time) for e in events}
    edges = build_edges(events, extra_edges)
    by_id = {e.id: e for e in events}
    incidents: list[FixtureIncident] = []
    for comp in components([e.id for e in events], edges):
        alerts = [
            IncidentAlertInput(alert_id=i, score=results[i], events=[by_id[i]], first_seen=by_id[i].event_time, last_seen=by_id[i].event_time)
            for i in comp
        ]
        inc_edges = [e for e in edges if e.from_alert_id in comp and e.to_alert_id in comp]
        sc = score_incident(IncidentInputs(tenant_id=events[0].tenant_id, incident_id="inc_" + comp[0], alerts=alerts, edges=inc_edges), computed_at=events[0].event_time)
        incidents.append(FixtureIncident(comp, sc, [i for i in comp if i in chain_ids], {i: results[i].priority.value for i in comp}))
    return incidents, edges, results


def summarize() -> dict[str, Any]:
    incidents, edges, _ = replay()
    chain_incidents = [i for i in incidents if i.chain_alert_ids]
    control_only = [i for i in incidents if not i.chain_alert_ids]
    chain_total = sum(len(i.chain_alert_ids) for i in chain_incidents)
    covered = sum(len(i.chain_alert_ids) for i in chain_incidents if i.score.page_required and i.score.priority.value == "critical")
    return {
        "hf_fixture_chain_alert_coverage": round(covered / chain_total, 4) if chain_total else None,
        "hf_fixture_incidents_for_chain": len(chain_incidents),
        "hf_fixture_control_false_pages": sum(i.score.page_required for i in control_only),
        "hf_fixture_edges": len(edges),
        "hf_fixture_detail": [
            {"alerts": i.alert_ids, "chain_alerts": i.chain_alert_ids, "priority": i.score.priority.value, "score": i.score.score,
             "page_required": i.score.page_required, "stages": list(i.score.stages_seen), "forced_by_rule": i.score.forced_by_rule}
            for i in incidents
        ],
    }
