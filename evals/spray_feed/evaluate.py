"""Score spray-feed-v1 under two policies and report. SCORING PHASE: reads the answer key (labels, split).

    python -m evals.spray_feed.evaluate                 # DEV split only (the only split calibration may look at)
    python -m evals.spray_feed.evaluate --final         # the held-out TEST split too: run ONCE, after every choice is made; the report records that it was the final run

Compared: the default `risk-policy-1.4` and `risk-policy-1.4+spray-signal-1.5` (the opt-in candidate pack). Metrics are per split, with Wilson 95% intervals:
  recall      of the hostile alerts (label medium), the share predicted Medium or higher; reported for all of them and for those inside the design scope (known_limit is None)
  false_med+  of the not-hostile alerts (label low / informational), the share predicted Medium or higher (the over-escalation a SOC pays for)
  precision   of everything predicted Medium or higher, the share that is hostile
  over_high   alerts predicted High or Critical: the rule must never get an alert there on its own, so any count above the baseline's is a failure
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tp_risk_engine import SPRAY_SIGNAL_PACK, AlertScoreState, get_policy, score
from triagepilot_schemas import ScoreInputs

from evals.expanded.evaluate import wilson
from evals.scenarios import T0
from evals.spray_feed import DATASET, load_scenarios

ROOT = Path(__file__).resolve().parents[2]
ANSWERS = ROOT / "evals" / "answers" / "spray-feed-v1.json"
REPORT = ROOT / "evals" / "reports" / "spray_feed_v1.json"
BASE, CAND = "risk-policy-1.4", f"risk-policy-1.4+{SPRAY_SIGNAL_PACK}"
ORDER = ["informational", "low", "medium", "high", "critical"]


def _ge(p: str, floor: str) -> bool:
    return ORDER.index(p) >= ORDER.index(floor)


def predict(sc: Any, policy_version: str) -> dict[str, Any]:
    pol = get_policy(policy_version)
    r = score(ScoreInputs(tenant_id="tnt_acme", alert_id=f"al_{sc.id}", events=sc.events, asset_context=sc.assets), pol, computed_at=T0)
    return {"priority": r.priority.value, "score": r.score, "override": [c for c in r.reason_codes if c.startswith("override:")]}


def incremental_agrees(sc: Any, policy_version: str, seed: int = 0) -> bool:
    """The state fed in a shuffled order, persisted halfway (to_dict / from_dict) must give the same priority as the batch score."""
    pol = get_policy(policy_version)
    evs = list(sc.events)
    random.Random(seed).shuffle(evs)
    st = AlertScoreState.new(pol)
    for e in evs[: len(evs) // 2]:
        st.add_event(e, pol)
    st = AlertScoreState.from_dict(json.loads(json.dumps(st.to_dict())))
    for e in evs[len(evs) // 2:]:
        st.add_event(e, pol)
    return st.score(pol, asset_context=sc.assets, computed_at=T0).priority.value == predict(sc, policy_version)["priority"]


def _ratio(k: int, n: int) -> dict[str, Any]:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "value": round(k / n, 4) if n else None, "wilson95": [None if lo is None else round(lo, 4), None if hi is None else round(hi, 4)]}


def summarize(rows: list[dict[str, Any]], pol: str) -> dict[str, Any]:
    pos = [r for r in rows if r["label"] == "medium"]
    scope = [r for r in pos if not r["known_limit"]]
    neg = [r for r in rows if r["label"] in ("low", "informational")]
    called = [r for r in rows if _ge(r[pol]["priority"], "medium")]
    return {
        "scenarios": len(rows),
        "recall_all_hostile": _ratio(sum(_ge(r[pol]["priority"], "medium") for r in pos), len(pos)),
        "recall_in_design_scope": _ratio(sum(_ge(r[pol]["priority"], "medium") for r in scope), len(scope)),
        "false_medium_plus": _ratio(sum(_ge(r[pol]["priority"], "medium") for r in neg), len(neg)),
        "precision_medium_plus": _ratio(sum(r["label"] == "medium" for r in called), len(called)),
        "over_high": sum(_ge(r[pol]["priority"], "high") for r in rows),
        "exact_band": _ratio(sum(r[pol]["priority"] == r["label"] for r in rows), len(rows)),
    }


def run(final: bool) -> dict[str, Any]:
    ans = json.loads(ANSWERS.read_text("utf-8"))["alerts"]
    splits = ("dev", "test") if final else ("dev",)
    rows = []
    for sc in load_scenarios():
        a = ans[sc.id]
        if a["split"] not in splits:
            continue
        rows.append({"id": sc.id, "family": a["family"], "split": a["split"], "label": a["priority"], "known_limit": a["known_limit"], "allowlisted": a["allowlisted"], "events": a["events"],
                     BASE: predict(sc, BASE), CAND: predict(sc, CAND), "incremental_agrees": incremental_agrees(sc, CAND)})
    rep: dict[str, Any] = {
        "dataset_version": DATASET, "created_at": datetime.now(UTC).isoformat(), "final_run": final, "splits_scored": list(splits), "baseline": BASE, "candidate": CAND,
        "disclosure": ("One author wrote the generator, the labels and the rule; labels were written before the rule existed and before any scenario was scored; no human review, no blind second "
                       "pass; tiny samples (Wilson intervals are wide); the data is fabricated and feed-shaped, not captured traffic. The dev/test split is by family; some benign look-alike "
                       "families (shared egress, scanner) exist only in dev, so the allowlist is checked on dev as a mechanism test, not as held-out evidence. "
                       "The dev false-escalation count (3 of 8) is exactly the three UNLABELLED benign look-alikes (shared-egress office, VPN password-expiry wave, internal scanner); their labelled twins stay quiet. Those three are counted in every number above, not excluded. The test split has no such look-alike, so its 0 of 8 does not show the precision risk is gone: a benign crowd behind an unlabelled shared address WILL fire."),
        "by_split": {sp: {pol: summarize([r for r in rows if r["split"] == sp], pol) for pol in (BASE, CAND)} for sp in splits},
        "incremental_equals_batch": all(r["incremental_agrees"] for r in rows),
        "rows": rows,
    }
    return rep


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--final", action="store_true", help="also score the held-out test split (once)")
    ap.add_argument("--out", default=str(REPORT))
    ap.add_argument("--no-write", action="store_true")
    a = ap.parse_args(argv)
    rep = run(a.final)
    if not a.no_write:
        Path(a.out).write_text(json.dumps(rep, indent=1) + "\n", "utf-8")
    for sp, by in rep["by_split"].items():
        for pol, m in by.items():
            print(f"[{sp}] {pol}: recall_all {m['recall_all_hostile']['k']}/{m['recall_all_hostile']['n']}  in_scope {m['recall_in_design_scope']['k']}/{m['recall_in_design_scope']['n']}  "
                  f"false_med+ {m['false_medium_plus']['k']}/{m['false_medium_plus']['n']}  precision {m['precision_medium_plus']['k']}/{m['precision_medium_plus']['n']}  over_high {m['over_high']}")
    print("incremental == batch on every scenario:", rep["incremental_equals_batch"])
    for r in rep["rows"]:
        mark = "" if r[BASE]["priority"] == r[CAND]["priority"] else "  <-- changed"
        print(f"  {r['split']:4} {r['id']:30} label {r['label']:13} 1.4 {r[BASE]['priority']:13} cand {r[CAND]['priority']:13}{mark}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
