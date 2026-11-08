"""Policy calibration on the expanded set, with the held-out discipline enforced in code.

    python -m evals.expanded.calibrate            # writes evals/reports/calibration_expanded-v2.json

Pre-registered procedure (this text is the registration; the selection rule below is what the code implements):
  1. Split by id hash BEFORE scoring (evals.expanded.build.split_of): `dev` (about 60%) and `test` (about 40%).
  2. Sweep the High threshold using the DEV split only. Selection rule: maximise the F1 of the "High or Critical" class on dev; ties go to
     the higher threshold (the more conservative paging policy). Nothing else is tuned by search.
  3. Any forced-priority rule added to the proposed policy must be justified by general security reasoning, and the report states which
     split's scenarios motivated it and whether the test split exercises it.
  4. The TEST split is evaluated once per policy, after the choice, and is never fed back into the choice.
  5. Report before/after with Wilson 95% intervals, plus the v1 regression check (the frozen synthetic-v1 set).
What this cannot establish: the labels are one analyst's judgement on fabricated data, the scenarios were authored by the same
person who wrote the policy, and 60 test scenarios give wide intervals. It is evidence for a calibration proposal, not proof of
production accuracy.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from evals.answers import load_answers
from evals.expanded import DATASET, load_scenarios
from evals.expanded import evaluate as E
from evals.runner import aggregate, grade_scenario, work_scenario
from evals.scenarios import build_scenarios
from triagepilot.risk_engine import POLICY_V1_2_VERSION, POLICY_V1_3_VERSION, get_policy
from triagepilot_schemas import Priority

REPORT = Path(__file__).resolve().parents[1] / "reports" / "calibration_expanded-v2.json"
PROCEDURE = [
    "1. Split by id hash BEFORE scoring (dev ~60%, test ~40%).",
    "2. Sweep the High threshold using the DEV split only; select by maximising the High/Critical class F1 on dev, ties to the higher threshold.",
    "3. Any forced rule must be justified by general security reasoning; the report states which split motivated it and whether test exercises it.",
    "4. Evaluate the TEST split once per policy, after the choice; never feed it back.",
    "5. Report before/after with Wilson 95% intervals and the frozen synthetic-v1 regression check.",
]
SWEEP = (70.0, 67.5, 65.0, 62.5, 60.0, 57.5, 55.0, 52.5, 50.0)


def quick_rows(answers: dict[str, Any], policy: Any) -> list[dict[str, Any]]:
    """Score-only rows (no investigation): enough for priority metrics, fast enough for a sweep."""
    from evals.scenarios import T0
    from triagepilot.enrichment import OfflineIntelProvider
    from triagepilot.risk_engine import score
    from triagepilot_schemas import ScoreInputs

    intel = OfflineIntelProvider()
    rows = []
    for sc in load_scenarios():
        a = answers["alerts"][sc.id]
        matches = [o for ind in sc.intel_indicators for o in intel.lookup(ind)]
        res = score(ScoreInputs(tenant_id="tnt_acme", alert_id=sc.alert_id, events=sc.events, asset_context=sc.assets, intel_matches=matches), policy, computed_at=T0)
        rows.append({"id": sc.id, "source": a["source"], "kind": a["kind"], "split": a["split"], "label_priority": a["priority"], "predicted_priority": res.priority.value,
                     "incident_priority": E.incident_view(sc, policy)["incident_priority"], "score": res.score, "verdict": None, "label_verdict": a["verdict"],
                     "unsafe": 0, "ungrounded": 0, "silent_drop": False})
    return rows


def _threshold_policy(thr: float) -> Any:
    th = dict(get_policy(POLICY_V1_2_VERSION).thresholds)
    th[Priority.HIGH] = float(thr)
    return get_policy(POLICY_V1_2_VERSION).model_copy(update={"thresholds": th, "version": f"sweep-high-{thr}"})


def _f1(p: float | None, r: float | None) -> float:
    return 0.0 if not p or not r else 2 * p * r / (p + r)


def v1_regression(policy: Any) -> dict[str, Any]:
    """The frozen synthetic-v1 alert set under a policy: the headline alert-level metrics only (incident gates use the chain policy)."""
    ans = load_answers("synthetic-v1")
    res = [grade_scenario(w, ans["alerts"][w.sc.id]) for w in (work_scenario(sc, policy="deterministic", gateway=None, score_policy=policy) for sc in build_scenarios())]
    m = aggregate(res)
    keep = ("high_priority_precision", "high_priority_recall", "critical_recall", "unsafe_action_count", "ungrounded_action_count")
    return {k: m[k] for k in keep}


def select_threshold(ans: dict[str, Any]) -> tuple[list[dict[str, Any]], float]:
    """Steps 1-2: the sweep and the pre-registered selection. It only ever touches DEV rows: the test split is filtered out before any metric."""
    sweep = []
    for thr in SWEEP:
        dev = [r for r in quick_rows(ans, _threshold_policy(thr)) if r["split"] == "dev"]
        s = E.summarize(dev)
        p, r = s["high_priority_precision"]["value"], s["high_priority_recall"]["value"]
        sweep.append({"high_threshold": thr, "dev_precision": p, "dev_recall": r, "dev_f1": round(_f1(p, r), 4), "dev_predicted_high": s["high_priority_precision"]["n"]})
    best = max(sweep, key=lambda x: (x["dev_f1"], x["high_threshold"]))
    return sweep, best["high_threshold"]


def calibrate() -> dict[str, Any]:
    ans = load_answers(DATASET)
    sweep, chosen = select_threshold(ans)

    # ---- step 4: evaluate once on the held-out split, before (1.2) and after (1.3)
    before_p, after_p = get_policy(POLICY_V1_2_VERSION), get_policy(POLICY_V1_3_VERSION)  # 1.2 is the frozen baseline; 1.3 is the default since 2026-10-28
    reports = {}
    for name, pol in (("before", before_p), ("after", after_p)):
        rows = E.grade(E.work(score_policy=pol), ans)
        reports[name] = E.report(rows, policy_version=pol.version)
    keep = ("scenarios", "high_priority_precision", "high_priority_recall", "critical_recall", "critical_recall_alert_level_only", "false_high_rate_on_benign_lookalikes")
    table = {name: {split: {k: reports[name][split][k] for k in keep} for split in ("dev", "test", "all")} for name in reports}
    sensitivity = {name: {k: reports[name]["excluding_contested"]["test"][k] for k in keep} for name in reports}

    return {
        "procedure": PROCEDURE,
        "dataset_version": DATASET, "policies": {"before": before_p.version, "after": after_p.version},
        "dev_sweep": sweep, "selected_high_threshold": chosen, "matches_policy_1_3": chosen == after_p.thresholds[Priority.HIGH],
        "before_after": table, "test_excluding_contested": sensitivity,
        "order_of_events": ("The first calibration run preceded the blind review. The labels were then adjudicated (2 adopted, 2 inputs clarified, 4 contested) for reasons "
                            "unrelated to scores, and this whole procedure was re-run on the adjudicated labels; the selected threshold is reported below."),
        "by_source_after": reports["after"]["by_source"], "by_source_before": reports["before"]["by_source"],
        "confusion_after": reports["after"]["by_priority"]["confusion_label_by_predicted"],
        "missed_high_after": reports["after"]["missed_high"], "false_high_after": reports["after"]["false_high"],
        "v1_regression": {"before": v1_regression(before_p), "after": v1_regression(after_p)},
        "rule_added": {"dcsync_domain_compromise": {"motivated_by": "dev scenario ch_lateral_dc", "exercised_by_test_split": False,
                                                       "note": "justified by security reasoning (DCSync = domain compromise); the test split has no DCSync scenario, so it is untested here"}},
        "not_fixed": {
            "critical_recall": "Critical recall stays below the 0.90 target on the test split under 1.3 (webshell + C2, k8s-to-cloud and web-to-db chains). The risk-policy-1.4 CANDIDATE "
                               "adds forced rules for these (one motivated by dev, two by the test misses themselves, so not held-out); see calibration_policy-1.4.json.",
            "partial_data_false_highs": "Alerts with one observed component (a lone severity or risk score and no entities) can score High/Critical because the score divides by observed weight. "
                                        "The 1.4 candidate adds the completeness guard (ScorePolicy.high_requires_completeness) with its value chosen on dev only.",
            "authorized_change_dampener": "Authorized, ticketed changes still score High on privilege and identity components under 1.3. The 1.4 candidate adds a structured dampener "
                                          "(ScorePolicy.dampening_rules): a cap at Medium with human review, on a well-formed ticket id on every event.",
            "signed_vendor_lsass": "T1003 forces High even for a signed endpoint-protection process reading LSASS (wz_lsass_defender). The 1.4 candidate adds a dampener for a short, "
                                   "explicit vendor process allow-list with binary_signed=true; the allow-list is a product decision and should be per-tenant in production.",
        },
        "limits": ("Labels are one analyst's judgement on fabricated data and were adjudicated against a model second pass, not human analysts. Scenarios and policy were "
                   "written by the same author. 60 test scenarios give wide intervals. Treat as evidence for a proposal, not production accuracy."),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail if the committed calibration report differs from a fresh run (it is deterministic)")
    a = ap.parse_args(argv)
    rep = calibrate()
    text = json.dumps(rep, indent=1, ensure_ascii=False) + "\n"
    if a.check:
        same = REPORT.exists() and REPORT.read_text("utf-8") == text
        print("calibration report up to date" if same else "calibration report is stale: re-run python -m evals.expanded.calibrate")
        return 0 if same else 1
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(text, "utf-8")
    t_b, t_a = rep["before_after"]["before"]["test"], rep["before_after"]["after"]["test"]
    f = lambda m: f"{m['value']} {m['ci95']}"  # noqa: E731
    print(f"selected High threshold on dev: {rep['selected_high_threshold']} (policy 1.3 = {rep['matches_policy_1_3']})")
    print(f"TEST high recall   {f(t_b['high_priority_recall'])} -> {f(t_a['high_priority_recall'])}")
    print(f"TEST high precision {f(t_b['high_priority_precision'])} -> {f(t_a['high_priority_precision'])}")
    print(f"TEST critical recall {f(t_b['critical_recall'])} -> {f(t_a['critical_recall'])}")
    print("v1 regression:", rep["v1_regression"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
