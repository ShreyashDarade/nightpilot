"""Release-gate-4 metrics, three ways, so nobody has to take a single number on trust.

    python -m evals.expanded.release_gate_views            # writes evals/reports/gate4_views.json
    python -m evals.expanded.release_gate_views --check    # fail if the committed file differs from a fresh run

Views (all use the same held-out TEST split and the same Wilson 95% intervals):
  key_at_blind_review     the answer key exactly as it stood when the supervisor's blind review (blind-reviewer-3) was taken
  key_with_adjudications  the current key: second- and third-pass adjudications applied (the numbers the strict gate uses)
  blind_agreed_subset     only the 30 scenarios the blind reviewer saw, and only those where its priority equals the adjudicated key's: the
                          labels two independent readings agree on. Small and not test-split specific, so reported over all splits too.
Also reported without the contested scenarios. No human has reviewed this set; every reviewer here is an AI.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from evals.answers import load_answers
from evals.expanded import DATASET
from evals.expanded import evaluate as E
from triagepilot.risk_engine import POLICY_V1_2_VERSION, POLICY_V1_3_VERSION, get_policy

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "evals" / "reports" / "gate4_views.json"
REVIEW = ROOT / "evals" / "answers" / "expanded-v2.label_review.json"
POLICIES = (POLICY_V1_2_VERSION, POLICY_V1_3_VERSION)
KEEP = ("scenarios", "high_priority_precision", "high_priority_recall", "critical_recall", "false_high_rate_on_benign_lookalikes")


def _pick(summary: dict[str, Any]) -> dict[str, Any]:
    return {k: summary[k] for k in KEEP}


def views(policy_versions: tuple[str, ...] = POLICIES) -> dict[str, Any]:
    ans = load_answers(DATASET)
    labels = json.loads(REVIEW.read_text("utf-8"))["labels"]
    third = {sid: r["third_pass"] for sid, r in labels.items() if "third_pass" in r}
    out: dict[str, Any] = {}
    for version in policy_versions:
        pol = get_policy(version)
        rows = E.grade(E.work(score_policy=pol), ans)
        at_review = []
        for r in rows:
            r2 = dict(r)
            t = third.get(r["id"])
            if t is not None:
                r2["label_priority"] = t["key_at_review"]["priority"]
            at_review.append(r2)
        agreed_ids = {sid for sid, t in third.items() if t["priority"] == ans["alerts"][sid]["priority"]}
        agreed = [r for r in rows if r["id"] in agreed_ids]
        per_view = {
            "key_at_blind_review": {"test": _pick(E.summarize([r for r in at_review if r["split"] == "test"])), "all": _pick(E.summarize(at_review))},
            "key_with_adjudications": {"test": _pick(E.summarize([r for r in rows if r["split"] == "test"])), "all": _pick(E.summarize(rows)),
                                       "test_excluding_contested": _pick(E.summarize([r for r in rows if r["split"] == "test" and not r.get("contested")])),
                                       "all_excluding_contested": _pick(E.summarize([r for r in rows if not r.get("contested")]))},
            "blind_agreed_subset": {"scenarios": len(agreed), "test_only": _pick(E.summarize([r for r in agreed if r["split"] == "test"])), "all_splits": _pick(E.summarize(agreed)),
                                    "definition": "the 30 scenarios the blind reviewer saw, restricted to those where its priority equals the adjudicated key's"},
        }
        out[version] = per_view
    return {
        "dataset_version": DATASET, "thresholds": E.THRESHOLDS, "policies": list(policy_versions), "views": out,
        "reading_guide": ("Differences between the views show how much the headline depends on label choices. The blind-agreed subset is small (wide intervals) and is not a "
                          "test-split number. NO HUMAN has reviewed this set; every reviewer was an AI."),
    }


def main(argv: list[str] | None = None) -> int:
    check = "--check" in (argv if argv is not None else sys.argv[1:])
    text = json.dumps(views(), indent=1, ensure_ascii=False) + "\n"
    if check:
        same = REPORT.exists() and REPORT.read_text("utf-8") == text
        print("gate4 views up to date" if same else "gate4 views are stale: re-run python -m evals.expanded.release_gate_views")
        return 0 if same else 1
    REPORT.write_text(text, "utf-8")
    f = lambda m: f"{m['value']} ({m['k']}/{m['n']}) {m['ci95']}"  # noqa: E731
    for v, pv in json.loads(text)["views"].items():
        print(f"== {v}")
        for name in ("key_at_blind_review", "key_with_adjudications"):
            t = pv[name]["test"]
            print(f"  {name:24s} TEST  P {f(t['high_priority_precision'])}  R {f(t['high_priority_recall'])}  critR {f(t['critical_recall'])}")
        b = pv["blind_agreed_subset"]
        print(f"  blind_agreed_subset (n={b['scenarios']})  ALL  P {f(b['all_splits']['high_priority_precision'])}  R {f(b['all_splits']['high_priority_recall'])}  critR {f(b['all_splits']['critical_recall'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
