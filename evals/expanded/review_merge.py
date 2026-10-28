"""Merge the blind second-pass results into the label-review file (BUILD-TIME ONLY).

    python -m evals.expanded.review_merge <dir with id_map.json and result_*.json>

The second pass was done by independent model reviewers that saw only events, assets and intel (opaque ids, no label, no rationale, no
engine output). They are NOT human analysts; the file says so. Re-running replaces the second_pass records, never the first pass.
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

from evals.expanded import common, defs_host, defs_identity, defs_infra  # noqa: F401
from evals.expanded.adjudication import ADOPTED, ADOPTED_3, CONTESTED_3, MINOR_3, THIRD_REVIEWER, decision

ROOT = Path(__file__).resolve().parents[2]
BLIND3 = ROOT / "evals" / "answers" / "blind-review-3" / "agreement.json"
REVIEW = ROOT / "evals" / "answers" / "expanded-v2.label_review.json"
P = ["informational", "low", "medium", "high", "critical"]
V = ["true_positive", "benign_true_positive", "false_positive", "insufficient_evidence"]


def _kappa(pairs: list[tuple[str, str]], labels: list[str]) -> float:
    n = len(pairs)
    po = sum(a == b for a, b in pairs) / n
    ca, cb = collections.Counter(a for a, _ in pairs), collections.Counter(b for _, b in pairs)
    pe = sum(ca[x] * cb[x] for x in labels) / n / n
    return round((po - pe) / (1 - pe), 3)


def main(argv: list[str]) -> int:
    d = Path(argv[0])
    idmap = json.loads((d / "id_map.json").read_text("utf-8"))
    results = {}
    for f in sorted(d.glob("result_*.json")):
        for r in json.loads(f.read_text("utf-8")):
            results[idmap[r["id"]]] = {**r, "reviewer": f"blind-model-reviewer-{f.stem.split('_')[1]}"}
    doc = json.loads(REVIEW.read_text("utf-8"))
    defs = {x.id: x for x in common.ALL}
    assert set(results) == set(defs) == set(doc["labels"]), "reviewed ids differ from the definitions"
    rank = {p: i for i, p in enumerate(P)}
    pri, ver, hi, within1, changed = [], [], 0, 0, []
    for sid, rec in doc["labels"].items():
        r, fp, now = results[sid], rec["first_pass"], defs[sid]
        status, why = decision(sid, (fp["priority"], fp["verdict"]), (r["priority"], r["verdict"]))
        rec["second_pass"] = {"status": status, "reviewer": r["reviewer"], "priority": r["priority"], "verdict": r["verdict"], "confidence": r["confidence"], "note": r["note"],
                              "resolution": why}
        rec["final"] = {"priority": now.priority, "verdict": now.verdict}
        rec["changed_after_review"] = (now.priority, now.verdict) != (fp["priority"], fp["verdict"])
        if rec["changed_after_review"]:
            changed.append(sid)
        pri.append((fp["priority"], r["priority"]))
        ver.append((fp["verdict"], r["verdict"]))
        hi += (fp["priority"] in ("high", "critical")) == (r["priority"] in ("high", "critical"))
        within1 += abs(rank[fp["priority"]] - rank[r["priority"]]) <= 1
    n = len(pri)
    benign = lambda v: "benign" if v in ("benign_true_positive", "false_positive") else v  # noqa: E731
    doc["reviewers"] = "independent MODEL reviewers (not human analysts), blind to labels, rationales and engine output; ids were opaque"
    doc["agreement"] = {
        "scenarios": n, "priority_exact": sum(a == b for a, b in pri), "priority_within_one_step": within1, "high_vs_not_agreement": hi,
        "verdict_exact": sum(a == b for a, b in ver), "verdict_agreement_with_benign_classes_merged": sum(benign(a) == benign(b) for a, b in ver),
        "cohen_kappa_priority": _kappa(pri, P), "cohen_kappa_verdict": _kappa(ver, V),
        "by_status": dict(collections.Counter(r["second_pass"]["status"] for r in doc["labels"].values())),
        "labels_changed_after_review": changed,
        "inputs_clarified_after_review_not_rereviewed": [s for s, r in doc["labels"].items() if r["second_pass"]["status"] == "input_clarified"],
        "caveat": "Agreement with a model reviewer is a consistency check, not ground truth. Real credibility needs human analysts labelling a sample blind.",
    }
    # ---- third pass: the supervisor's blind review of 30 scenarios (AI, independent context)
    b3 = json.loads(BLIND3.read_text("utf-8"))
    third = {r["scenario"]: r for r in b3["rows"]}
    for sid, r in third.items():
        exact = (r["key_priority"], r["key_verdict"]) == (r["blind_priority"], r["blind_verdict"])
        if sid in ADOPTED_3:
            status, why = "adopted_reviewer", ADOPTED_3[sid][2]
        elif sid in CONTESTED_3:
            status, why = "contested", CONTESTED_3[sid]
        elif sid in MINOR_3:
            status, why = "minor_difference", MINOR_3[sid]
        else:
            assert exact, f"unadjudicated disagreement: {sid}"
            status, why = "agree", "Both gave the same priority and verdict."
        doc["labels"][sid]["third_pass"] = {
            "status": status, "reviewer": THIRD_REVIEWER, "case": r["case"], "priority": r["blind_priority"], "verdict": r["blind_verdict"], "confidence": r["blind_conf"],
            "reviewer_marked_contested": r["blind_contested"], "key_at_review": {"priority": r["key_priority"], "verdict": r["key_verdict"]}, "rationale": r["rationale"], "resolution": why,
        }
    changed_all = sorted(s for s, r in doc["labels"].items() if (r["final"]["priority"], r["final"]["verdict"]) != (r["first_pass"]["priority"], r["first_pass"]["verdict"]))
    assert set(changed_all) == set(ADOPTED) | set(ADOPTED_3), changed_all
    for sid in doc["labels"]:
        doc["labels"][sid]["changed_after_review"] = sid in changed_all
    doc["agreement"]["labels_changed_after_review"] = changed_all
    b3s = b3["summary"]
    doc["agreement"]["third_pass"] = {**b3s, "reviewer": THIRD_REVIEWER, "by_status": dict(collections.Counter(r["third_pass"]["status"] for r in doc["labels"].values() if "third_pass" in r)),
                                      "sampling": "30 scenarios, 5 per source, chosen by hash (supervisor)", "files": "evals/answers/blind-review-3/"}
    doc["reviewers"] = ("AI reviewers only, all blind to labels and rationales: three model reviewers who each covered a third of the 163 scenarios (blind-model-reviewer-1..3) and "
                        "blind-reviewer-3 (AI, independent context) over a 30-scenario sample. NO HUMAN has reviewed this set.")
    doc["agreement"]["caveat"] = "Agreement with AI reviewers is a consistency check, not ground truth. NO HUMAN has reviewed this set; real credibility needs human analysts labelling a sample blind."
    REVIEW.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", "utf-8")
    print(json.dumps(doc["agreement"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
