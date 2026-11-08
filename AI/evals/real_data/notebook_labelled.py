"""Real-data evaluation, step 2: ALERT-level precision and recall on the three captures whose attacker events are defined by the OTRF Threat Hunter Playbook's own hunt queries.

    python -m evals.real_data.notebook_labelled [--out AI/evals/reports/real_data_notebook_labelled.json] [--check]

Labels: "analytic-defined: OTRF Threat Hunter Playbook <notebook> analytic <n> @ f7a58156" (evals/real_data/playbook_queries.py: each analytic is a literal translation of a notebook
cell, tied to the pinned notebook by the cell's sha256). An EVENT is an attacker event when at least one analytic of its notebook returns it. Nothing else labels an event: not the clock, not
the event's content, not a Sigma match, not TriagePilot's own score.

Scoring unit is the product's: the ALERT (events grouped by triagepilot.correlation.fingerprint_for after replay.to_alert and the Wazuh normalizer; evals/real_data/capture_recall.py). An alert is
POSITIVE if it holds at least one attacker event, otherwise BENIGN. "Flagged" = priority High or Critical under the policy.
  precision          flagged positive alerts / flagged alerts               (Wilson 95% interval)
  recall             flagged positive alerts / positive alerts              (Wilson 95% interval)
  prevalence         positive alerts / all alerts: the precision an engine that flagged EVERY alert would get. Read precision against it, never alone.
  attacker events    how many the analytics return, how many were raised as an alert by replay.to_alert at all, how many sit in a flagged alert
  mixed alerts       positive alerts that also hold non-attacker events (the alert grouping cannot separate them; the label is "contains", stated, not hidden)
The numbers are small by construction (a Playbook analytic returns a handful of events): every count is printed with n and the intervals are wide. That is the result.
Both policies (1.4 and 1.5) are scored on the same alerts. The context caveats of capture_recall (no asset inventory, no intel, no tenant rules, no incidents; replay carries no ATT&CK ids) apply.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from evals.real_data import capture_recall as C
from evals.real_data import playbook_queries as Q

REPORT = Path(__file__).resolve().parents[1] / "reports" / "real_data_notebook_labelled.json"
SCHEMA = "real-data-notebook-labelled-1"


def wilson(k: int, n: int, z: float = 1.96) -> list[float | None]:
    """Wilson score interval (the same formula the calibration reports use: evals/expanded/evaluate.py)."""
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def _ratio(k: int, n: int) -> dict[str, Any]:
    return {"value": round(k / n, 4) if n else None, "k": k, "n": n, "ci95": wilson(k, n)}


def line_of(ev: Any) -> int:
    return int(ev.raw_event_id.rsplit(":", 1)[1])


def label_capture(notebook: str, capture: str) -> dict[str, Any]:
    events = list(C.real_inputs.mordor_events(capture))
    returned = Q.attacker_lines(notebook, events)
    attacker = set().union(*returned.values())
    by_alert, counts = C.capture_alerts(capture, iter(events))
    scored = C.score_alerts(by_alert)
    lines_of = {fp: {line_of(e) for e in evs} for fp, evs in by_alert.items()}
    positive = {fp for fp, ls in lines_of.items() if ls & attacker}
    raised = set().union(*lines_of.values()) if lines_of else set()
    per_policy: dict[str, Any] = {}
    for version, rows in scored.items():
        flagged = {fp for fp, r in rows.items() if r["priority"] in C.HIGH_OR_ABOVE}
        tp = len(flagged & positive)
        in_flagged = set().union(*(lines_of[fp] for fp in flagged)) if flagged else set()
        per_policy[version] = {
            "flagged_alerts": len(flagged), "precision": _ratio(tp, len(flagged)), "recall": _ratio(tp, len(positive)),
            "attacker_events_in_flagged_alerts": len(attacker & in_flagged),
            "missed_positive_alerts": [{"alert": fp, "title": by_alert[fp][0].title, "priority": rows[fp]["priority"], "score": rows[fp]["score"]} for fp in sorted(positive - flagged)],
            "flagged_benign_alerts": [{"alert": fp, "title": by_alert[fp][0].title, "priority": rows[fp]["priority"], "score": rows[fp]["score"]} for fp in sorted(flagged - positive)],
        }
    return {
        "capture": capture, "notebook": notebook, "label": f"analytic-defined: OTRF Threat Hunter Playbook {notebook} @ {Q.PLAYBOOK_COMMIT[:8]}",
        "analytics": {a.n: {"cell_sha256": a.cell_sha256, "describes": a.describes, "events_returned": len(returned[a.n]),
                            **({"note": "returns 0 events on this capture as published (the translation is not adjusted to make it match)"} if not returned[a.n] else {})}
                      for a in Q.ANALYTICS if a.notebook == notebook},
        "attacker_events": {"returned_by_analytics": len(attacker), "raised_as_alert_by_replay": len(attacker & raised), "not_raised_as_alert": len(attacker - raised)},
        "alerts": {"total": len(by_alert), "positive": len(positive), "benign": len(by_alert) - len(positive), "prevalence": _ratio(len(positive), len(by_alert)),
                   "mixed_positive_alerts": sum(1 for fp in positive if lines_of[fp] - attacker)},
        "event_counts": counts, "policies": per_policy,
    }


def run() -> dict[str, Any]:
    verified = Q.verify_notebooks()
    caps = [label_capture(nb, cap) for nb, cap in Q.CAPTURE_OF.items()]
    pooled: dict[str, Any] = {}
    for version in C.POLICIES:
        tp = sum(round(c["policies"][version]["precision"]["k"]) for c in caps)
        fl = sum(c["policies"][version]["flagged_alerts"] for c in caps)
        pos = sum(c["alerts"]["positive"] for c in caps)
        pooled[version] = {"precision": _ratio(tp, fl), "recall": _ratio(tp, pos)}
    return {
        "schema": SCHEMA, "replay_mode": C.REPLAY_MODE, "parser_versions": dict(C.PARSER_VERSIONS), "headline": C.HEADLINE, "policies": list(C.POLICIES), "playbook": C.real_inputs.provenance(Q.PLAYBOOK_SOURCE), "playbook_commit": Q.PLAYBOOK_COMMIT,
        "notebook_cells_verified": verified, "captures": caps,
        "pooled_over_the_three_captures": {**pooled, "note": "pooled alert counts; three captures and a handful of attacker events each, so the intervals are wide"},
        "ground_truth": "analytic-defined (Threat Hunter Playbook queries translated literally); a capture whose notebook cannot be translated faithfully is not in this report",
        "not_labelled": [{"capture": c, "reason": "its metadata YAML links no Playbook notebook"} for c in ("execution_host_psh_python_webserver", "persistence_host_proxylogon_ssrf_rce_poc",
                                                                                                   "privilege_escalation_host_cmd_service_mod_fax", "discovery_host_empire_shell_samr_EnumDomainUsers")],
        "scoring_context": "the same as real_data_capture_recall.json (engine's own signals only: no asset inventory, no intel, no tenant rules, no incidents; replay carries no ATT&CK ids)",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--check", action="store_true", help="fail if the written report differs from a fresh run (deterministic)")
    a = ap.parse_args(argv)
    rep = run()
    text = json.dumps(rep, indent=1, ensure_ascii=False) + "\n"
    if a.check:
        same = a.out.exists() and a.out.read_text("utf-8") == text
        print("notebook-labelled report up to date" if same else "notebook-labelled report is stale")
        return 0 if same else 1
    a.out.write_text(text, "utf-8")
    for c in rep["captures"]:
        for v, p in c["policies"].items():
            print(f"{c['notebook']} {v}: flagged {p['flagged_alerts']} precision {p['precision']['k']}/{p['precision']['n']} recall {p['recall']['k']}/{p['recall']['n']} | positives {c['alerts']['positive']}/{c['alerts']['total']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
