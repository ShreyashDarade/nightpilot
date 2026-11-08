"""risk-policy-1.4: a pre-registered, dev-only procedure with the held-out test split evaluated once. 1.4 (without the opt-in pack) is the DEFAULT since 2026-10-29.

    python -m evals.expanded.calibrate_policy_1_4            # writes evals/reports/calibration_policy-1.4.json
    python -m evals.expanded.calibrate_policy_1_4 --check    # fail if the committed report differs from a fresh run (it is deterministic)

What 1.4 adds to 1.3 (all structured, none free text; see triagepilot/risk_engine/policy.py for the definitions and the reasoning):
  * a completeness guard (ScorePolicy.high_requires_completeness)
  * two dampening rules (ScorePolicy.dampening_rules): an authorised change identified by a well-formed ticket id, and LSASS access by a signed process of an
    allow-listed security vendor. A cap at Medium with human review, never a suppression, never applied to Critical.
  * one forced-Critical rule motivated by a DEV scenario (aws_root_console_login_no_mfa).
The two forced rules motivated by TEST misses are the opt-in rule pack `candidate-critical-rules-2026-10`, not part of the default.

PRE-REGISTRATION (this text was written before the first 1.4 number was computed; the code below implements it):
  1. FIXED, not searched: the rule definitions, the dampening definitions and the vendor list. They come from security reasoning, not from a sweep.
  2. INCLUSION on DEV only. A forced rule is kept only if, on the dev split, it never raises a scenario above its label (zero dev over-escalations). A rule
     that fires on no dev scenario is kept but flagged "unexercised on dev: justified by reasoning only". A dampening rule is kept only if on the dev split it
     never demotes a scenario that was correct (or below its label) under 1.3 to below its label.
  3. SEARCHED on DEV only: the completeness guard value in GUARDS (None means no guard). Objective: maximise the F1 of the "High or Critical" class on dev;
     ties go to None and then to the lower value (the smallest intervention).
  4. The TEST split is evaluated once per policy after all choices and is never fed back: 1.3 (baseline), 1.4 (guard + dampening + the dev-motivated forced rule)
     and 1.4+pack (adds the two forced rules motivated by test misses).
  5. DISCLOSURE (not part of the procedure, but part of the record): the author had already seen which test scenarios 1.3 missed (wz_fim_webshell, ch_web_to_db,
     ch_k8s_to_cloud) when writing the webshell and k8s-to-cloud rules, so the pack's test numbers are contaminated for exactly those scenarios and cannot be read as a
     held-out improvement. That is why the pack is opt-in and labelled "not yet validated on held-out data"; 1.4 contains only changes motivated by dev scenarios or
     by general reasoning and is the clean held-out comparison against 1.3.
  6. A candidate rule that FAILED inclusion on dev during design is recorded, not hidden: cloud_valid_account_known_malicious_ip (T1078 + known-malicious intel)
     raised the High-labelled dev scenario id_travel_admin_nomfa to Critical, so it was rejected.
What this cannot establish: one analyst's labels on fabricated data (no human review), policy and scenarios by the same author, 60 test scenarios.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from evals.answers import load_answers
from evals.expanded import DATASET, load_scenarios
from evals.expanded import evaluate as E
from evals.expanded.calibrate import _f1, quick_rows, v1_regression
from evals.scenarios import T0
from triagepilot.enrichment import OfflineIntelProvider
from triagepilot.risk_engine import (
    CANDIDATE_CRITICAL_PACK,
    POLICY_V1_3_VERSION,
    POLICY_V1_4_VERSION,
    get_policy,
    policy_v1_4,
    score,
)
from triagepilot.risk_engine import policy as P
from triagepilot_schemas import ScoreInputs

REPORT = Path(__file__).resolve().parents[1] / "reports" / "calibration_policy-1.4.json"
PROVENANCE = Path(__file__).with_name("calibration_1_4_provenance.json")  # why the figures moved on 2026-11-07 (old -> new); carried in the report
GUARDS: tuple[float | None, ...] = (None, 0.3, 0.4, 0.5, 0.6, 0.7)
RANK = {p: i for i, p in enumerate(("informational", "low", "medium", "high", "critical"))}
REJECTED = {
    "cloud_valid_account_known_malicious_ip": {
        "definition": {"technique": "T1078", "intel_confidence_gte": 0.7, "min": "critical"},
        "why_rejected": "on dev it raised id_travel_admin_nomfa (label high) to critical: one over-escalation, so it failed the inclusion criterion. The k8s-to-cloud structure it "
                        "was meant for is covered by the narrower k8s_secret_theft_to_cloud rule instead.",
    },
}
# Per-miss analysis, written by hand from the scenario inputs. `signal` is the structural evidence, `rule` the 1.4 rule aimed at it (None = none proposed).
MISS_ANALYSIS: dict[str, dict[str, Any]] = {
    "cl_root_login_no_mfa": {
        "describe": "One CloudTrail ConsoleLogin by the AWS root user with MFA off, from an address never seen, flagged impossible travel. The score is 80.7 (High) because severity is "
                    "'high' and the asset is the root account (criticality 100) but there is no exploitability or exposure input, so it never reaches 85.",
        "signal": "root principal + console sign-in source + MFA absent, on one event: structural, no free text.", "rule": "aws_root_console_login_no_mfa", "motivated_by": "dev",
    },
    "wz_fim_webshell": {
        "describe": "A new .php file in the web root of an internet-facing server (T1505.003) followed by an outbound connection from the web server process to an address with a known-malicious "
                    "intel match. Score 71.8: High by the lowered threshold but not Critical, because the file event carries no technique-level escalation.",
        "signal": "ATT&CK technique T1505.003 (web shell) on a server asset.", "rule": "webshell_on_server", "motivated_by": "test (seen after the 1.3 test evaluation); opt-in pack",
    },
    "ch_web_to_db": {
        "describe": "A four-stage chain on one web server and its database: web shell dropped (T1505.003), database credential file read (T1552.001), bulk database export (T1213), 2.5 GB "
                    "outbound transfer (T1041). Scored High at alert and incident level; each stage is individually only High and the chain bonus does not reach 85.",
        "signal": "the same T1505.003 web-shell technique anchors the chain.", "rule": "webshell_on_server", "motivated_by": "test (seen after the 1.3 test evaluation); opt-in pack",
    },
    "ch_k8s_to_cloud": {
        "describe": "Container shell on a node (T1059.004/T1609), then a cluster-wide secrets list by a service account (T1552.007), then a cloud AssumeRole with the harvested credentials "
                    "(T1078.004) from a known-malicious address. Scored High; the three planes are linked only by evidence the scorer does not weigh as a chain.",
        "signal": "secrets read inside the cluster (T1552.007) AND cloud valid-account use (T1078.004) in one alert, with a known-malicious intel match.", "rule": "k8s_secret_theft_to_cloud",
        "motivated_by": "test (seen after the 1.3 test evaluation); opt-in pack",
    },
}


def _policy_variants(guard: float | None, rules: list[dict], dampening: list[dict]) -> Any:
    return policy_v1_4(guard=guard, rules=rules, dampening=dampening).model_copy(update={"version": "candidate"})


def _eff(r: dict[str, Any]) -> str:
    return E._eff(r)


def _dev(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r["split"] == "dev"]  # the ONLY place the dev filter is applied before any selection metric


def _changes(base: list[dict[str, Any]], new: list[dict[str, Any]]) -> list[dict[str, Any]]:
    b = {r["id"]: r for r in base}
    return [{"id": r["id"], "split": r["split"], "label": r["label_priority"], "before": _eff(b[r["id"]]), "after": _eff(r)} for r in new if _eff(b[r["id"]]) != _eff(r)]


def audit_rules(ans: dict[str, Any]) -> dict[str, Any]:
    """Step 2: the dev-only inclusion test for every forced and dampening rule."""
    base_pol = get_policy(POLICY_V1_3_VERSION)
    base_dev = _dev(quick_rows(ans, base_pol))
    out: dict[str, Any] = {"forced": {}, "dampening": {}}
    kept_rules, kept_damp = [], []
    for rule in [*P.V1_4_EXTRA_RULES, *P.RULE_PACKS[CANDIDATE_CRITICAL_PACK]["rules"]]:
        pol = base_pol.model_copy(update={"min_priority_rules": [*base_pol.min_priority_rules, rule]})
        ch = _changes(base_dev, _dev(quick_rows(ans, pol)))
        over = [c for c in ch if RANK[c["after"]] > RANK[c["label"]]]
        fixed = [c for c in ch if RANK[c["before"]] < RANK[c["label"]] <= RANK[c["after"]]]
        ok = not over
        out["forced"][rule["id"]] = {"dev_changed": ch, "dev_over_escalations": over, "dev_fixed": fixed, "kept": ok,
                                     "exercised_on_dev": bool(ch), "note": None if ch else "unexercised on dev: justified by reasoning only"}
        if ok:
            kept_rules.append(rule)
    for rule in P.V1_4_DAMPENING_RULES:
        pol = base_pol.model_copy(update={"dampening_rules": [rule]})
        ch = _changes(base_dev, _dev(quick_rows(ans, pol)))
        wrong = [c for c in ch if RANK[c["after"]] < RANK[c["label"]]]  # demoted to below its label (it was at or above it before, or the change made it worse)
        right = [c for c in ch if RANK[c["after"]] >= RANK[c["label"]]]
        ok = not wrong
        out["dampening"][rule["id"]] = {"dev_changed": ch, "dev_wrong_demotions": wrong, "dev_correct_demotions": right, "kept": ok, "exercised_on_dev": bool(ch)}
        if ok:
            kept_damp.append(rule)
    return {"audit": out, "kept_rules": kept_rules, "kept_dampening": kept_damp}


def select_guard(ans: dict[str, Any], rules: list[dict], dampening: list[dict]) -> tuple[list[dict[str, Any]], float | None]:
    """Step 3: DEV rows only."""
    sweep = []
    for g in GUARDS:
        s = E.summarize(_dev(quick_rows(ans, _policy_variants(g, rules, dampening))))
        p, r = s["high_priority_precision"]["value"], s["high_priority_recall"]["value"]
        sweep.append({"guard": g, "dev_precision": p, "dev_recall": r, "dev_f1": round(_f1(p, r), 4), "dev_predicted_high": s["high_priority_precision"]["n"],
                      "dev_false_high_rate_on_lookalikes": s["false_high_rate_on_benign_lookalikes"]["value"]})
    best = max(sweep, key=lambda x: (x["dev_f1"], x["guard"] is None, -(x["guard"] or 0.0)))  # ties: None first, then the lower value
    return sweep, best["guard"]


def _summ(rows: list[dict[str, Any]]) -> dict[str, Any]:
    keep = ("scenarios", "high_priority_precision", "high_priority_recall", "critical_recall", "false_high_rate_on_benign_lookalikes", "silent_drop_count", "unsafe_action_count")
    return {k: E.summarize(rows)[k] for k in keep}


def _reasons(sc: Any, pol: Any) -> list[str]:
    intel = OfflineIntelProvider()
    m = [o for ind in sc.intel_indicators for o in intel.lookup(ind)]
    res = score(ScoreInputs(tenant_id="tnt_acme", alert_id=sc.alert_id, events=sc.events, asset_context=sc.assets, intel_matches=m), pol, computed_at=T0)
    return [c for c in res.reason_codes if c.startswith(("override:", "guard:", "dampened:", "route:", "invalid_"))]


def calibrate() -> dict[str, Any]:
    ans = load_answers(DATASET)
    inc = audit_rules(ans)
    rules, damp = inc["kept_rules"], inc["kept_dampening"]
    pack_of = {r["id"] for r in P.RULE_PACKS[CANDIDATE_CRITICAL_PACK]["rules"]}
    sweep, guard = select_guard(ans, [r for r in rules if r["id"] not in pack_of], damp)  # the guard is tuned for the default policy, without the opt-in pack

    registered = get_policy(POLICY_V1_4_VERSION)
    pack_ids = {r["id"] for r in P.RULE_PACKS[CANDIDATE_CRITICAL_PACK]["rules"]}
    adopted_rules = [r for r in rules if r["id"] not in pack_ids]
    pack_rules = [r for r in rules if r["id"] in pack_ids]
    variants = {
        "1.3": get_policy(POLICY_V1_3_VERSION),
        "1.4": policy_v1_4(guard=guard, rules=adopted_rules, dampening=damp),
        "1.4+pack": policy_v1_4(guard=guard, rules=[*adopted_rules, *pack_rules], dampening=damp).model_copy(update={"version": f"{POLICY_V1_4_VERSION}+{CANDIDATE_CRITICAL_PACK}"}),
    }
    rows = {name: E.grade(E.work(score_policy=pol), ans) for name, pol in variants.items()}  # step 4: the test split is looked at here, once per policy
    table = {name: {split: _summ([r for r in rr if split == "all" or r["split"] == split]) for split in ("dev", "test", "all")} for name, rr in rows.items()}
    contested = {name: _summ([r for r in rr if r["split"] == "test" and not r["contested"]]) for name, rr in rows.items()}

    scs = {s.id: s for s in load_scenarios()}
    analysis = []
    for sid, a in ((sid, a) for sid, a in MISS_ANALYSIS.items()):
        row13 = next(r for r in rows["1.3"] if r["id"] == sid)
        row14 = next(r for r in rows["1.4"] if r["id"] == sid)
        row14p = next(r for r in rows["1.4+pack"] if r["id"] == sid)
        analysis.append({"id": sid, "split": row13["split"], "label": row13["label_priority"], "score_1_3": row13["score"], "completeness": row13["completeness"],
                         "priority_1_3": _eff(row13), "priority_1_4": _eff(row14), "priority_1_4_with_pack": _eff(row14p),
                         "fixed_by_1_4": RANK[_eff(row14)] >= RANK[row13["label_priority"]], "fixed_by_pack": RANK[_eff(row14p)] >= RANK[row13["label_priority"]],
                         "rule_reason_codes_with_pack": _reasons(scs[sid], variants["1.4+pack"]), **a})
    still_missed = {name: [{"id": r["id"], "split": r["split"], "predicted": _eff(r)} for r in rr if r["label_priority"] == "critical" and _eff(r) != "critical"] for name, rr in rows.items()}
    diffs = {name: _changes(rows["1.3"], rows[name]) for name in ("1.4", "1.4+pack")}
    return {
        "procedure": __doc__.split("PRE-REGISTRATION")[1].split("What this cannot establish")[0].strip(),
        "dataset_version": DATASET, "baseline": POLICY_V1_3_VERSION, "adopted": POLICY_V1_4_VERSION,
        "inclusion_on_dev": inc["audit"], "rejected_during_design": REJECTED,
        "candidate_policy_note": "risk-policy-1.4 was a candidate in this procedure and was adopted as the default on 2026-10-29",
        "dev_guard_sweep": sweep, "selected_guard": guard, "matches_registered_policy": registered.high_requires_completeness == guard
        and [r["id"] for r in registered.min_priority_rules] == [r["id"] for r in variants["1.4"].min_priority_rules]
        and [r["id"] for r in P.RULE_PACKS[CANDIDATE_CRITICAL_PACK]["rules"]] == [r["id"] for r in pack_rules]
        and [r["id"] for r in registered.dampening_rules] == [r["id"] for r in damp],
        "dev_and_test_by_policy": table, "test_excluding_contested": contested,
        "changes_vs_1_3": diffs, "critical_misses_after": still_missed, "per_miss_analysis": analysis,
        "v1_regression": {"1.3": v1_regression(variants["1.3"]), "1.4": v1_regression(variants["1.4"])},
        "contamination": ("The opt-in pack (webshell_on_server, k8s_secret_theft_to_cloud) was written after the 1.3 test misses were known: its test numbers for wz_fim_webshell, "
                          "ch_web_to_db and ch_k8s_to_cloud are NOT held-out evidence, so the pack is opt-in and labelled 'not yet validated on held-out data'. 1.4 (the default; "
                          "no test-motivated rule) is the clean comparison against 1.3."),
        "rule_pack": {"id": CANDIDATE_CRITICAL_PACK, "status": P.RULE_PACKS[CANDIDATE_CRITICAL_PACK]["status"], "rules": [r["id"] for r in pack_rules]},
        "release_gate_4": ("NOT MET under 1.4: held-out High recall is below the 0.80 target (dev_and_test_by_policy['1.4']['test']) and Critical recall is below 0.90; "
                           "the pack's 1.00 Critical recall is contaminated."),
        "provenance_2026_11_07": json.loads(PROVENANCE.read_text("utf-8")),
        "limits": ("Labels are one analyst's judgement on fabricated data and were adjudicated against model second/third passes, not human analysts. Scenarios and policy share an author. 60 test "
                   "scenarios give wide intervals. The ticket check is a format check, not a lookup in a change system. Evidence for a proposal, not production accuracy."),
    }


def main(argv: list[str] | None = None) -> int:
    check = "--check" in (argv if argv is not None else sys.argv[1:])
    rep = calibrate()
    text = json.dumps(rep, indent=1, ensure_ascii=False) + "\n"
    if check:
        same = REPORT.exists() and REPORT.read_text("utf-8") == text
        print("policy 1.4 calibration report up to date" if same else "policy 1.4 calibration report is stale: re-run python -m evals.expanded.calibrate_policy_1_4")
        return 0 if same else 1
    REPORT.write_text(text, "utf-8")
    f = lambda m: f"{m['value']} ({m['k']}/{m['n']}) {m['ci95']}"  # noqa: E731
    print("kept forced rules:", [r for r, v in rep["inclusion_on_dev"]["forced"].items() if v["kept"]], "| kept dampening:", [r for r, v in rep["inclusion_on_dev"]["dampening"].items() if v["kept"]])
    print("dev guard sweep:", [(s["guard"], s["dev_f1"]) for s in rep["dev_guard_sweep"]], "-> selected", rep["selected_guard"], "| matches registered policy:", rep["matches_registered_policy"])
    for split in ("dev", "test"):
        for name, t in rep["dev_and_test_by_policy"].items():
            print(f"{split.upper():4s} {name:5s} P {f(t[split]['high_priority_precision'])}  R {f(t[split]['high_priority_recall'])}  critR {f(t[split]['critical_recall'])}  falseHigh {f(t[split]['false_high_rate_on_benign_lookalikes'])}")
    print("critical misses after:", rep["critical_misses_after"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
