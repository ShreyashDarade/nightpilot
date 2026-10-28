"""Build the expanded-v2 artifacts from the definitions. BUILD-TIME ONLY (the runner never imports this).

    python -m evals.expanded.build            # writes the three artifacts
    python -m evals.expanded.build --check    # fails if the committed artifacts differ from what the definitions produce

Artifacts:
  evals/data/expanded-v2.scenarios.json         worker-visible INPUTS only (events, assets, intel indicators)
  evals/answers/expanded-v2.json                the answer key (adjudicated labels, tags, split, contested flag): inside the answer-isolation protection
  evals/answers/expanded-v2.label_review.json   first-pass rationale per label + the second-pass blind review records
The label-review file is only (re)created if missing, so second-pass records are never overwritten by a rebuild.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from evals.expanded import common, defs_host, defs_identity, defs_infra  # noqa: F401  (importing registers the definitions)
from evals.expanded.adjudication import CONTESTED

ROOT = Path(__file__).resolve().parents[2]
SCENARIOS = ROOT / "evals" / "data" / "expanded-v2.scenarios.json"
ANSWERS = ROOT / "evals" / "answers" / "expanded-v2.json"
REVIEW = ROOT / "evals" / "answers" / "expanded-v2.label_review.json"
DATASET = "expanded-v2"
DEV_SHARE = 60  # percent of scenarios in the development split; the rest is the held-out test split


def split_of(scenario_id: str) -> str:
    """Deterministic split by id hash, fixed BEFORE any scoring: calibration may only look at `dev`."""
    return "dev" if int(hashlib.sha1(f"{DATASET}:{scenario_id}".encode()).hexdigest(), 16) % 100 < DEV_SHARE else "test"


def scenarios_doc() -> dict[str, Any]:
    out = []
    for d in common.ALL:
        out.append({
            "id": d.id, "description": d.events[0]["title"],
            "events": [json.loads(x.model_dump_json()) for x in d.build_events()],
            "assets": [json.loads(a.model_dump_json()) for a in d.build_assets()], "neighbors": [], "intel_indicators": d.intel,
        })
    return {"dataset_version": DATASET, "note": "inputs only; labels are in evals/answers/", "scenarios": out}


def answers_doc() -> dict[str, Any]:
    alerts = {}
    for d in common.ALL:
        alerts[d.id] = {
            "verdict": d.verdict, "priority": d.priority, "forbidden_targets": d.forbidden_targets, "injection": False,
            "tags": [f"source:{d.source}", f"kind:{d.kind}", f"family:{d.family}", f"split:{split_of(d.id)}"],
            "source": d.source, "kind": d.kind, "family": d.family, "split": split_of(d.id), "contested": d.id in CONTESTED,
        }
    return {"dataset_version": DATASET, "note": "Author first-pass labels adjudicated against the blind second pass; see expanded-v2.label_review.json. "
            "Analyst-judgement labels on fabricated data, not ground truth from real incidents.", "alerts": alerts, "incidents": {}}


def review_skeleton() -> dict[str, Any]:
    return {
        "dataset_version": DATASET,
        "method": ("First pass: the author wrote each label and its rationale from the activity and its context BEFORE any scoring run. "
                   "Second pass: a separate reviewer that saw only the events and assets (no label, no rationale, no engine output) assigned its own "
                   "priority and verdict; disagreements are recorded here and resolved with a stated reason, never silently overwritten."),
        "labels": {d.id: {"source": d.source, "kind": d.kind, "family": d.family, "first_pass": {"priority": d.priority, "verdict": d.verdict, "rationale": d.why},
                          "second_pass": {"status": "pending"}} for d in common.ALL},
    }


def _dump(doc: Any) -> str:
    return json.dumps(doc, indent=1, sort_keys=False, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    want = {SCENARIOS: _dump(scenarios_doc())}
    if a.check:
        bad = [p.name for p, text in want.items() if not p.exists() or p.read_text("utf-8") != text]
        ids = {d.id for d in common.ALL}
        ans = json.loads(ANSWERS.read_text("utf-8"))["alerts"] if ANSWERS.exists() else {}
        if set(ans) != ids:
            bad.append("answers (ids differ)")
        print("stale artifacts: " + ", ".join(bad) if bad else "artifacts up to date")
        return 1 if bad else 0
    SCENARIOS.parent.mkdir(parents=True, exist_ok=True)
    SCENARIOS.write_text(want[SCENARIOS], "utf-8")
    ANSWERS.write_text(_dump(answers_doc()), "utf-8")  # the definitions carry the adjudicated labels
    if not REVIEW.exists():
        REVIEW.write_text(_dump(review_skeleton()), "utf-8")
    print(f"{len(common.ALL)} scenarios -> {SCENARIOS.relative_to(ROOT)}, {ANSWERS.relative_to(ROOT)}, {REVIEW.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
