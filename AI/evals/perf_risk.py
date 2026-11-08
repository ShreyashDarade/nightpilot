"""Per-event cost of the risk engine on realistic inputs (the code that runs on every ingested event).

    python -m evals.perf_risk

Prints best-of-N wall times in milliseconds for: a full `score()` of an alert with 1 / 10 / 100 / 1,000 occurrences; the marginal cost of ONE more occurrence with an
`AlertScoreState` (add + score); `score_incident()` for 5 / 50 / 500 member alerts without and with a warm `StageCache` (after one new alert); and one event through a
`ScopeEvaluator` with 500 registered identities. Absolute numbers depend on the machine; the SHAPES are the point (flat vs growing).
"""

from __future__ import annotations

import time
from datetime import timedelta

from evals.expanded import load_scenarios
from evals.scenarios import T0
from triagepilot.risk_engine import DEFAULT_POLICY, AlertScoreState, ScopeEvaluator, score, score_incident
from triagepilot.risk_engine.chain import StageCache
from triagepilot_schemas import (
    AgentIdentity,
    ChainEdge,
    Entity,
    IncidentAlertInput,
    IncidentInputs,
    NormalizedEvent,
    ScoreInputs,
)


def best(fn, reps: int = 5) -> float:
    out = []
    for _ in range(reps):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return min(out)


def alert_costs() -> list[str]:
    sc = next(s for s in load_scenarios() if s.id == "wz_win_psexec_service")
    rows = []
    for n in (1, 10, 100, 1000):
        evs = [sc.events[0].model_copy(update={"id": f"o{i}", "event_time": T0 + timedelta(seconds=i)}) for i in range(n + 30)]
        inp = ScoreInputs(tenant_id="t", alert_id="a", events=evs[:n], asset_context=sc.assets)
        full = best(lambda inp=inp: score(inp, DEFAULT_POLICY))
        st = AlertScoreState.from_events(evs[:n], DEFAULT_POLICY)
        marg = []
        for e in evs[n:]:
            t = time.perf_counter()
            st.add_event(e)
            st.score(DEFAULT_POLICY, asset_context=sc.assets)
            marg.append((time.perf_counter() - t) * 1000)
        rows.append(f"  alert with {n:5d} occurrences: full score() {full:9.2f} ms | one more occurrence (incremental) {sorted(marg)[len(marg) // 2]:7.3f} ms")
    return rows


def incident_costs() -> list[str]:
    sc = next(s for s in load_scenarios() if s.id == "ch_endpoint_ransom_full")
    rows = []
    for m in (5, 50, 500):
        members, edges = [], []
        for k in range(m + 1):
            evs = [e.model_copy(update={"id": f"{e.id}_{k}", "event_time": e.event_time + timedelta(seconds=k * 10)}) for e in sc.events[:3]]
            sr = score(ScoreInputs(tenant_id="t", alert_id=f"al{k}", events=evs, asset_context=sc.assets), DEFAULT_POLICY, computed_at=T0)
            members.append(IncidentAlertInput(alert_id=f"al{k}", score=sr, events=evs, first_seen=evs[0].event_time, last_seen=evs[-1].event_time))
            if k:
                edges.append(ChainEdge(from_alert_id=f"al{k - 1}", to_alert_id=f"al{k}", kind="observed", reason="x"))
        base = IncidentInputs(tenant_id="t", incident_id="i", alerts=members[:m], edges=edges[: m - 1])
        nxt = IncidentInputs(tenant_id="t", incident_id="i", alerts=members, edges=edges)
        cache = StageCache()
        score_incident(base, cache=cache)
        cold = best(lambda nxt=nxt: score_incident(nxt), 3)
        warm = best(lambda nxt=nxt, cache=cache: score_incident(nxt, cache=cache), 3)
        rows.append(f"  incident with {m + 1:4d} alerts ({3 * (m + 1):5d} events): score_incident no cache {cold:8.2f} ms | one new alert, warm StageCache {warm:7.2f} ms")
    return rows


def scope_costs() -> list[str]:
    idents = [AgentIdentity(id=f"ag{k}", tenant_id="t", name="n", kind="ci_token", owner="o", declared_purpose="p", allowed_scopes=["egress:*.internal"],
                            principals=[f"system:serviceaccount:team{k}:runner"]) for k in range(500)]
    ev = NormalizedEvent(id="e", tenant_id="t", raw_event_id="r", source="infra", event_time=T0, event_type="k8s_audit", title="t", entities=[Entity(kind="user", value="system:serviceaccount:team7:runner")],
                         fields={"k8s": {"verb": "create", "resource": "secrets"}}, parser_version="p")
    evaluator = ScopeEvaluator(idents)
    return [f"  one event vs 500 identities: ScopeEvaluator.violations_for {best(lambda: evaluator.violations_for(ev), 200):7.3f} ms"]


def main() -> None:
    for title, rows in (("alert scoring", alert_costs()), ("incident (chain) scoring", incident_costs()), ("agent scope", scope_costs())):
        print(title)
        for row in rows:
            print(row)


if __name__ == "__main__":
    main()
