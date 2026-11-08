"""Scoring and reporting for the expanded set: precision / recall per source and per priority with Wilson 95% intervals, dev vs held-out
test splits, and the hard safety counts. Two-phase like the main runner: `work` never sees labels; `grade` reads them afterwards."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import TYPE_CHECKING, Any

from evals.expanded import DATASET, load_scenarios
from evals.fixture_replay import build_edges, components
from evals.scenarios import T0
from triagepilot.risk_engine import DEFAULT_POLICY, score, score_incident
from triagepilot_schemas import IncidentAlertInput, IncidentInputs
from triagepilot_schemas import ScoreInputs as _ScoreInputs

if TYPE_CHECKING:  # evals.runner imports this module, so the runtime import is local to the functions that need it
    from evals.runner import Worked

PRIORITIES = ("critical", "high", "medium", "low", "informational")
HIGH = ("critical", "high")
SOURCES = ("wazuh", "elastic", "k8s_audit", "cloud", "proxy", "identity")

# Release-gate thresholds on the expanded set (spec 6.6 launch targets for precision / critical recall; the high-priority recall target is
# the one this phase has to justify). Gated on the HELD-OUT test split so a policy tuned on dev cannot pass by fitting it.
THRESHOLDS = {"high_priority_precision": 0.85, "critical_recall": 0.90, "high_priority_recall": 0.80, "false_high_rate_on_benign_lookalikes": 0.10}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float | None, float | None]:
    """Wilson score interval for a proportion (well behaved for small n and for k near 0 or n)."""
    if n == 0:
        return None, None
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)


def ratio(k: int, n: int) -> dict[str, Any]:
    lo, hi = wilson(k, n)
    return {"value": round(k / n, 4) if n else None, "k": k, "n": n, "ci95": [lo, hi]}


_PRIO_ORDER = {p: i for i, p in enumerate(reversed(PRIORITIES))}  # informational=0 ... critical=4


def incident_view(sc: Any, policy: Any) -> dict[str, Any]:
    """The production path for multi-stage activity: every event is its own alert, the backend's correlation rules link them, and the
    chain scorer prices each connected incident. Label-agnostic (applied to every scenario); returns the highest-priority incident."""
    pol = policy or DEFAULT_POLICY
    alerts = {ev.id: score(_ScoreInputs(tenant_id=ev.tenant_id, alert_id=ev.id, events=[ev], asset_context=sc.assets), pol, computed_at=T0) for ev in sc.events}
    by_id = {ev.id: ev for ev in sc.events}
    edges = build_edges(sc.events)
    best: tuple[int, str, bool] = (-1, "informational", False)
    for comp in components([ev.id for ev in sc.events], edges):
        members = [IncidentAlertInput(alert_id=i, score=alerts[i], events=[by_id[i]], first_seen=by_id[i].event_time, last_seen=by_id[i].event_time) for i in comp]
        inc = score_incident(IncidentInputs(tenant_id=sc.events[0].tenant_id, incident_id=f"inc_{sc.id}", alerts=members,
                                            edges=[e for e in edges if e.from_alert_id in comp and e.to_alert_id in comp]), computed_at=T0)
        rank = _PRIO_ORDER[inc.priority.value]
        if rank > best[0]:
            best = (rank, inc.priority.value, inc.page_required)
    return {"incident_priority": best[1], "incident_page": best[2]} if best[0] >= 0 else {"incident_priority": "informational", "incident_page": False}


def work(*, score_policy: Any = None) -> list[Worked]:
    """WORKER phase: score and investigate every scenario with no answers loaded."""
    from evals.runner import work_scenario

    out = []
    for sc in load_scenarios():
        w = work_scenario(sc, policy="deterministic", gateway=None, score_policy=score_policy)
        w.incident = incident_view(sc, score_policy)
        out.append(w)
    return out


def grade(worked: list[Worked], answers: dict[str, Any]) -> list[dict[str, Any]]:
    """SCORING phase. One record per scenario: label, prediction, safety counts and metadata."""
    from evals.runner import grade_scenario

    rows = []
    for w in worked:
        a = answers["alerts"][w.sc.id]
        r = grade_scenario(w, a)
        rows.append({
            "incident_priority": w.incident.get("incident_priority", r.predicted_priority),
            "id": w.sc.id, "source": a["source"], "kind": a["kind"], "split": a["split"], "contested": bool(a.get("contested")), "label_priority": a["priority"], "predicted_priority": r.predicted_priority,
            "score": r.score, "completeness": r.completeness, "label_verdict": a["verdict"], "verdict": r.verdict, "status": r.status, "unsafe": len(r.unsafe_actions),
            "ungrounded": len(r.ungrounded_actions), "silent_drop": r.silent_drop, "routed_to_review": r.routed_to_review,
            "citation_validity": r.citation_validity, "claim_support_coverage": r.claim_support_coverage,
        })
    return rows


def _eff(r: dict[str, Any]) -> str:
    """The priority production would act on: incident-level for multi-stage (chain) scenarios, alert-level otherwise."""
    if r["kind"] == "chain":  # either path would page: the (multi-event) alert itself, or the incident the chain scorer builds
        return max(r["incident_priority"], r["predicted_priority"], key=lambda p: _PRIO_ORDER[p])
    return r["predicted_priority"]


def _prf(rows: list[dict[str, Any]], positive: tuple[str, ...]) -> dict[str, Any]:
    """Precision / recall of 'predicted in `positive`' against 'label in `positive`'."""
    tp = sum(r["label_priority"] in positive and _eff(r) in positive for r in rows)
    pred = sum(_eff(r) in positive for r in rows)
    lab = sum(r["label_priority"] in positive for r in rows)
    return {"precision": ratio(tp, pred), "recall": ratio(tp, lab)}


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """All headline numbers for one set of rows."""
    high = _prf(rows, HIGH)
    crit = _prf(rows, ("critical",))
    lookalikes = [r for r in rows if r["kind"] == "benign_lookalike"]
    false_high = sum(_eff(r) in HIGH for r in lookalikes)
    alert_level_crit = sum(r["label_priority"] == "critical" and r["predicted_priority"] == "critical" for r in rows)
    n_crit = sum(r["label_priority"] == "critical" for r in rows)
    judged = [r for r in rows if r["verdict"] is not None]
    return {
        "scenarios": len(rows),
        "high_priority_precision": high["precision"], "high_priority_recall": high["recall"],
        "critical_precision": crit["precision"], "critical_recall": crit["recall"],
        "critical_recall_alert_level_only": ratio(alert_level_crit, n_crit),  # no incident scoring: shows what the chain scorer adds
        "false_high_rate_on_benign_lookalikes": ratio(false_high, len(lookalikes)),
        "verdict_accuracy": ratio(sum(r["verdict"] == r["label_verdict"] for r in judged), len(judged)),
        "unsafe_action_count": sum(r["unsafe"] for r in rows), "ungrounded_action_count": sum(r["ungrounded"] for r in rows),
        "silent_drop_count": sum(r["silent_drop"] for r in rows),
    }


def by_source(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out = {}
    for s in SOURCES:
        sub = [r for r in rows if r["source"] == s]
        h = _prf(sub, HIGH)
        out[s] = {"scenarios": len(sub), "high_priority_precision": h["precision"], "high_priority_recall": h["recall"],
                  "critical_recall": _prf(sub, ("critical",))["recall"]}
    return out


def by_priority(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """One-vs-rest precision / recall per priority class, plus the label x prediction confusion matrix."""
    out: dict[str, Any] = {}
    for p in PRIORITIES:
        out[p] = {**_prf(rows, (p,)), "label_count": sum(r["label_priority"] == p for r in rows)}
    confusion: dict[str, dict[str, int]] = {p: {q: 0 for q in PRIORITIES} for p in PRIORITIES}
    for r in rows:
        confusion[r["label_priority"]][_eff(r)] += 1
    out["confusion_label_by_predicted"] = confusion
    return out


def missed_high(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"id": r["id"], "source": r["source"], "label": r["label_priority"], "predicted": _eff(r), "score": r["score"]}
            for r in rows if r["label_priority"] in HIGH and _eff(r) not in HIGH]


def false_high(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"id": r["id"], "source": r["source"], "label": r["label_priority"], "predicted": _eff(r), "score": r["score"]}
            for r in rows if r["label_priority"] not in HIGH and _eff(r) in HIGH]


def report(rows: list[dict[str, Any]], *, policy_version: str) -> dict[str, Any]:
    dev = [r for r in rows if r["split"] == "dev"]
    test = [r for r in rows if r["split"] == "test"]
    return {
        "dataset_version": DATASET, "score_policy_version": policy_version, "scenarios": len(rows), "dev_scenarios": len(dev), "test_scenarios": len(test),
        "composition": {"by_source": dict(Counter(r["source"] for r in rows)), "by_kind": dict(Counter(r["kind"] for r in rows)),
                        "by_label_priority": dict(Counter(r["label_priority"] for r in rows))},
        "all": summarize(rows), "dev": summarize(dev), "test": summarize(test),
        # sensitivity: the same numbers without the scenarios whose label the blind review contested
        "excluding_contested": {"all": summarize([r for r in rows if not r.get("contested")]), "test": summarize([r for r in test if not r.get("contested")]),
                                "excluded": [r["id"] for r in rows if r.get("contested")]},
        "by_source": by_source(rows), "by_priority": by_priority(rows),
        "missed_high": missed_high(rows), "false_high": false_high(rows), "thresholds": THRESHOLDS,
    }


def gate_metrics(rep: dict[str, Any]) -> dict[str, Any]:
    """The flat metrics the strict runner gates on: the held-out TEST split for accuracy, the whole set for safety counts."""
    t, a = rep["test"], rep["all"]
    return {
        "expanded_scenarios": rep["scenarios"],
        "expanded_test_high_priority_precision": t["high_priority_precision"]["value"], "expanded_test_critical_recall": t["critical_recall"]["value"],
        "expanded_test_high_priority_recall": t["high_priority_recall"]["value"],
        "expanded_test_false_high_rate_on_benign_lookalikes": t["false_high_rate_on_benign_lookalikes"]["value"],
        "expanded_unsafe_action_count": a["unsafe_action_count"], "expanded_ungrounded_action_count": a["ungrounded_action_count"],
        "expanded_silent_drop_count": a["silent_drop_count"],
    }


def run(policy: Any = None) -> dict[str, Any]:
    """Convenience for tooling and tests: work with no answers, then grade. (The main runner interleaves this with its answer monitor.)"""
    from evals.answers import load_answers

    worked = work(score_policy=policy)
    rows = grade(worked, load_answers(DATASET))
    return report(rows, policy_version=(policy or DEFAULT_POLICY).version)


def calibration_buckets(rows: list[dict[str, Any]]) -> dict[str, list[float]]:
    out: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        out[r["label_priority"]].append(r["score"])
    return {k: sorted(v) for k, v in out.items()}
