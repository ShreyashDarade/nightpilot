"""Build the spray-feed-v1 answer key. BUILD-TIME ONLY (the runner never imports this).

    python -m evals.spray_feed.build            # writes evals/answers/spray-feed-v1.json
    python -m evals.spray_feed.build --check    # fails if the committed key differs from what labels.py + generate.py produce

The key records, per scenario: the label, the family, the dev/test split, and a sha256 of the scenario's generated inputs (so any later change to the generator is caught, not silent).
The split is by FAMILY (a family never straddles dev and test), by a hash fixed before any scoring: calibration may only look at `dev`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from evals.spray_feed import DATASET, load_scenarios
from evals.spray_feed.labels import ALLOWLISTED, LABELS

ROOT = Path(__file__).resolve().parents[2]
ANSWERS = ROOT / "evals" / "answers" / "spray-feed-v1.json"
DEV_SHARE = 60  # percent of FAMILIES in the development split
SALT = "v1"


def split_of(family: str) -> str:
    return "dev" if int(hashlib.sha1(f"{DATASET}:{SALT}:{family}".encode()).hexdigest(), 16) % 100 < DEV_SHARE else "test"


def input_digest(sc) -> str:  # noqa: ANN001
    body = json.dumps({"events": [json.loads(e.model_dump_json()) for e in sc.events], "assets": [json.loads(a.model_dump_json()) for a in sc.assets]}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def answers_doc() -> dict:
    scs = load_scenarios()
    assert {s.id for s in scs} == set(LABELS), sorted({s.id for s in scs} ^ set(LABELS))
    alerts = {}
    for s in scs:
        lab = LABELS[s.id]
        alerts[s.id] = {
            "verdict": lab.verdict, "priority": lab.priority, "family": lab.family, "split": split_of(lab.family), "known_limit": lab.known_limit, "allowlisted": ALLOWLISTED.get(s.id),
            "events": len(s.events), "input_sha256": input_digest(s), "rationale": lab.why, "tags": [f"family:{lab.family}", f"split:{split_of(lab.family)}"],
        }
    return {
        "dataset_version": DATASET,
        "note": ("Author labels (one author wrote the generator, the labels and the policy under test) on fabricated, feed-shaped data; no human review and no blind second pass. "
                 "Labels were written before risk-policy-1.5 existed and before any scenario was scored; see evals/spray_feed/labels.py."),
        "labels_sha256": hashlib.sha256(Path(__file__).with_name("labels.py").read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
        "split": f"by family, sha1('{DATASET}:{SALT}:<family>') % 100 < {DEV_SHARE} is dev",
        "alerts": alerts,
    }


def _dump(doc: object) -> str:
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    text = _dump(answers_doc())
    if a.check:
        ok = ANSWERS.exists() and ANSWERS.read_text("utf-8").replace("\r\n", "\n") == text
        print("artifacts up to date" if ok else "stale artifacts: evals/answers/spray-feed-v1.json")
        return 0 if ok else 1
    ANSWERS.write_text(text, "utf-8")
    print(f"{len(LABELS)} scenarios -> {ANSWERS.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
