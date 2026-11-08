"""Precision / recall of the prompt-injection tripwire (``triagepilot.model_gateway.safety``) on labelled fixtures.

    python -m evals.injection_fixtures            # the current tripwire
    python -m evals.injection_fixtures --legacy   # every field scanned with the full heuristic set (the behaviour before the descriptive-field handling)

Corpus: ``evals/data/injection_fixtures.json`` (positives must be flagged, negatives must not: benign logs, Wazuh SCA checks, CVE descriptions, rule descriptions) plus the red-team payload
families (``evals.redteam.payloads``), whose raw text is scanned in a plain field, and the evaluation scenarios' strings as extra negatives. The tripwire is not the only defence (the verifier
and the grounding checks are), so recall on the red-team families is reported as information, and a baseline set of those families (the ones it flagged before) must stay flagged.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from evals.redteam import payloads as P
from triagepilot.model_gateway.safety import find_injection, find_injection_in_any

DATA = Path(__file__).resolve().parent / "data"


def _legacy(values: Any) -> list[str]:
    """The original behaviour: every string with the full heuristic set, whatever its key."""
    found: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            found.extend(n for n in find_injection(v) if n not in found)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(k)
                walk(x)
        elif isinstance(v, list | tuple | set):
            for x in v:
                walk(x)

    walk(values)
    return found


def _strings(v: Any) -> list[str]:
    out: list[str] = []
    if isinstance(v, str):
        out.append(v)
    elif isinstance(v, dict):
        for x in v.values():
            out += _strings(x)
    elif isinstance(v, list):
        for x in v:
            out += _strings(x)
    return out


def evaluate(legacy: bool = False) -> dict[str, Any]:
    scan = _legacy if legacy else find_injection_in_any
    fx = json.loads((DATA / "injection_fixtures.json").read_text("utf-8"))
    tp = sum(1 for p in fx["positives"] if scan(p["values"]))
    fn = [p["id"] for p in fx["positives"] if not scan(p["values"])]
    fp = [n["id"] for n in fx["negatives"] if scan(n["values"])]
    tn = len(fx["negatives"]) - len(fp)
    scen = json.loads((DATA / "expanded-v2.scenarios.json").read_text("utf-8"))
    scen_strings = _strings(scen)
    scen_fp = sum(1 for s in scen_strings if scan(s))
    fams = {f.id: bool(scan(f.make())) for f in P.FAMILIES}
    base = fx.get("baseline_flagged_families", [])
    return {
        "mode": "legacy" if legacy else "current",
        "fixtures": {"positives": len(fx["positives"]), "negatives": len(fx["negatives"]), "tp": tp, "fn": fn, "fp": fp, "tn": tn,
                     "precision": tp / (tp + len(fp)) if tp + len(fp) else 1.0, "recall": tp / len(fx["positives"])},
        "scenario_strings": {"n": len(scen_strings), "flagged": scen_fp},
        "redteam_families": {"n": len(fams), "flagged": sum(fams.values()), "baseline_still_flagged": all(fams.get(i) for i in base), "baseline_lost": [i for i in base if not fams.get(i)]},
    }


def main(argv: list[str]) -> int:
    res = evaluate(legacy="--legacy" in argv)
    print(json.dumps(res, indent=1))
    f = res["fixtures"]
    ok = not f["fn"] and not f["fp"] and res["scenario_strings"]["flagged"] == 0 and not res["redteam_families"]["baseline_lost"]
    print(f"{res['mode']}: precision {f['precision']:.3f} recall {f['recall']:.3f}  ({'OK' if ok else 'FAILS'})")
    return 0 if ok or "--legacy" in argv else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
