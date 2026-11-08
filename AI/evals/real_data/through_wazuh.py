"""Real-data evaluation THROUGH the Wazuh ruleset: the alerts Wazuh's own manager raised from the replayed events, scored by TriagePilot under policies 1.4 and 1.5.

    python -m evals.real_data.through_wazuh --run atomics-r1 [--out AI/evals/reports/real_data_through_wazuh_atomics-r1.json] [--check]

Input: data/replay/<run>.alerts.jsonl + .alerts.manifest.json (lane DATA's `replay.py export`): the verbatim `_source` of every wazuh-alerts document tagged for the run (the manager's analysisd decoded
the replayed events, Wazuh's ruleset raised the alerts, Filebeat shipped them). Each document goes through the SAME path the Wazuh connector uses: the Wazuh normalizer, the product's alert
fingerprint, then triagepilot.risk_engine.score. No scoring code is written here; no label comes from TriagePilot.

Reported per capture, next to the direct-replay numbers (evals/reports/real_data_capture_recall.json, never replaced):
  * Wazuh's alert volume, rule and level histograms, and how many alerts carry ATT&CK ids (rule.mitre.id)
  * under each policy: alerts by priority, flagged = High or Critical, and WHAT the flagged alerts are: a table by (Wazuh rule id, description, source image) so the noise is visible, not summarised away
  * the false-positive load named by the supervisor: flagged alerts that are Wazuh rule 92910 raised for `RuntimeBroker.exe` accessing Explorer. That this pattern is ordinary Windows behaviour is stated by the
    reader of this report (and visible in Wazuh's own rule text); it is NOT a label in the datasets, so it is reported as a COUNT OF A PATTERN, and it never enters precision or recall.
  * capture-level recall (>= 1 flagged alert) and, for the three notebook-labelled captures, ALERT-level precision and recall with Wilson 95% intervals, the labels being the Playbook analytics of
    evals/real_data/playbook_queries.py. A product alert is POSITIVE if one of the Wazuh documents in it is an attacker event, matched by the replay's `tpReplaySource` (capture file and physical line) stamped on every Wazuh alert. Attacker events that no Wazuh alert covers are counted as "no alert raised by Wazuh's ruleset".
Policy 1.5 now has ATT&CK ids to resolve, so 1.4 and 1.5 can differ here; every differing alert is listed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from evals.real_data import capture_recall as C
from evals.real_data import notebook_labelled as N
from evals.real_data import playbook_queries as Q

ROOT = Path(__file__).resolve().parents[3]
REPLAY_DIR = ROOT / "data" / "replay"
SCHEMA = "real-data-through-wazuh-1"
RUNTIMEBROKER_RULE = "92910"
TAG = ("data", "win", "eventdata", "tpReplayDataset")


def dig(doc: dict[str, Any], *path: str) -> Any:
    cur: Any = doc
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def doc_source(src: dict[str, Any]) -> str | None:
    """`<capture file>:<0-based physical line>` stamped by the replay on every event: the exact original line of the alert's event (unique per alert; lane DATA verified 0 duplicates)."""
    v = dig(src, "data", "win", "eventdata", "tpReplaySource")
    return str(v) if v else None


def read_export(run: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    jl, man = REPLAY_DIR / f"{run}.alerts.jsonl", REPLAY_DIR / f"{run}.alerts.manifest.json"
    manifest = json.loads(man.read_text("utf-8"))
    raw = jl.read_bytes()
    if manifest.get("sha256") and hashlib.sha256(raw).hexdigest() != manifest["sha256"]:
        raise ValueError(f"{jl.name}: sha256 does not match its manifest (the export changed after it was written)")
    return [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()], manifest


def dataset_of(hit: dict[str, Any]) -> str | None:
    tag = dig(hit["_source"], *TAG)
    return str(tag) if tag else None


def runtimebroker(src: dict[str, Any]) -> bool:
    img = str(dig(src, "data", "win", "eventdata", "sourceImage") or "")
    return str(dig(src, "rule", "id")) == RUNTIMEBROKER_RULE and img.lower().endswith("runtimebroker.exe")


def capture_row(dataset: str, hits: list[dict[str, Any]], labels: set[str] | None) -> dict[str, Any]:
    by_alert: dict[str, list[Any]] = {}
    src_of: dict[str, dict[str, Any]] = {}
    failed = 0
    for h in hits:
        src = h["_source"]
        res = C.normalize("wazuh", src, tenant_id=C.TENANT, raw_event_id=h["_id"], event_id=h["_id"])
        if res.event is None:
            failed += 1
            continue
        src_of[res.event.id] = src
        by_alert.setdefault(C.fingerprint_for(res.event, res.native_alert_id).value, []).append(res.event)
    scored = C.score_alerts(by_alert)
    n = len(by_alert)
    rules = Counter(str(dig(h["_source"], "rule", "id")) for h in hits)
    levels = Counter(str(dig(h["_source"], "rule", "level")) for h in hits)
    with_mitre = sum(1 for h in hits if dig(h["_source"], "rule", "mitre", "id"))
    row: dict[str, Any] = {
        "dataset": dataset, "wazuh_alert_documents": len(hits), "normalize_failed": failed, "product_alerts": n, "wazuh_alerts_with_mitre": with_mitre,
        "wazuh_levels": dict(sorted(levels.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0)), "wazuh_top_rules": dict(rules.most_common(8)),
        "policies": {},
    }
    key_of = {fp: {doc_source(src_of[e.id]) for e in evs} - {None} for fp, evs in by_alert.items()}
    positive = {fp for fp, ks in key_of.items() if labels and ks & labels} if labels is not None else None
    for version, rows in scored.items():
        flagged = {fp for fp, r in rows.items() if r["priority"] in C.HIGH_OR_ABOVE}
        composition = Counter()
        images: Counter[str] = Counter()
        flagged_docs = rb = 0
        for fp in flagged:
            docs = [src_of[e.id] for e in by_alert[fp]]
            flagged_docs += len(docs)
            rb += sum(runtimebroker(d) for d in docs)  # Wazuh documents inside flagged alerts that are the RuntimeBroker pattern (the product groups them by rule, event type and host)
            images.update(str(dig(d, "data", "win", "eventdata", "sourceImage") or "").rsplit("\\", 1)[-1].lower() or "(none)" for d in docs)
            first = docs[0]
            composition[(str(dig(first, "rule", "id")), str(dig(first, "rule", "description")), str(dig(first, "data", "win", "eventdata", "sourceImage") or ""))] += 1
        pol: dict[str, Any] = {
            "priority_counts": dict(sorted(Counter(r["priority"] for r in rows.values()).items())), "flagged_alerts": len(flagged), "reached_high_or_critical": bool(flagged),
            "flagged_wazuh_documents": flagged_docs, "flagged_wazuh_documents_runtimebroker_pattern": rb, "flagged_wazuh_documents_by_source_image": dict(images.most_common(6)),
            "flagged_composition": [{"rule_id": k[0], "description": k[1], "source_image": k[2], "alerts": v} for k, v in composition.most_common(12)],
        }
        if positive is not None:
            tp = len(flagged & positive)
            pol.update({"precision": N._ratio(tp, len(flagged)), "recall": N._ratio(tp, len(positive)), "positive_alerts": len(positive),
                        "prevalence": N._ratio(len(positive), n)})
        row["policies"][version] = pol
    a, b, c16 = (scored[v] for v in C.POLICIES)
    row["priority_changes_1_4_to_1_6"] = C.priority_changes(by_alert, a, c16)
    row["deltas_1_4_to_1_5"] = [{"alert": fp, "title": by_alert[fp][0].title, "techniques": sorted({t for e in by_alert[fp] for t in e.attack_techniques}),
                                 "before": {k: a[fp][k] for k in ("priority", "score", "reason_codes")}, "after": {k: b[fp][k] for k in ("priority", "score", "reason_codes")}}
                                for fp in a if (a[fp]["priority"], a[fp]["score"], a[fp]["reason_codes"]) != (b[fp]["priority"], b[fp]["score"], b[fp]["reason_codes"])]
    if labels is not None:
        covered = set().union(*key_of.values()) if key_of else set()
        row["attacker_events"] = {"labelled": len(labels), "covered_by_a_wazuh_alert": len(labels & covered), "no_alert_raised_by_wazuh_ruleset": len(labels - covered)}
    return row


def attacker_sources(notebook: str, capture: str) -> set[str]:
    """The `tpReplaySource` strings of the attacker events (the Playbook analytics' results). Lines are PHYSICAL line numbers of the capture file, counted exactly as replay.read_events counts them."""
    path = C.real_inputs.mordor_sets()[capture]
    numbered = list(C.replay.read_events(path))
    positions = set().union(*Q.attacker_lines(notebook, [d for _, d in numbered]).values())
    return {f"{path.name}:{numbered[i][0]}" for i in positions}


def run(run_id: str) -> dict[str, Any]:
    hits, manifest = read_export(run_id)
    by_ds: dict[str, list[dict[str, Any]]] = {}
    for h in hits:
        by_ds.setdefault(dataset_of(h) or "(untagged)", []).append(h)
    notebook_of = {cap: nb for nb, cap in Q.CAPTURE_OF.items()}
    direct = {c["capture"]: c for c in json.loads(C.REPORT.read_text("utf-8"))["otrf_mordor"]} if C.REPORT.exists() else {}
    rows = []
    in_run = set(manifest.get("alerts_per_dataset") or by_ds)  # every dataset the run sent, zero-alert ones included
    for ds in sorted(set(by_ds) | in_run):
        cap = ds.removeprefix("mordor:")
        labels = attacker_sources(notebook_of[cap], cap) if cap in notebook_of else None
        row = capture_row(ds, by_ds.get(ds, []), labels)
        d = direct.get(cap)
        row["direct_replay"] = None if d is None else {"alerts": d["alerts"], "reached_high_or_critical": d["policies"][C.POLICIES[0]]["reached_high_or_critical"], "priority_counts": d["policies"][C.POLICIES[0]]["priority_counts"]}
        row["ground_truth"] = ("analytic-defined: OTRF Threat Hunter Playbook " + notebook_of[cap]) if cap in notebook_of else "capture-level (metadata YAML names the attack); no event-level labels"
        rows.append(row)
    measured = [r for r in rows if r["wazuh_alert_documents"]]
    return {
        "schema": SCHEMA, "replay_mode": "through_wazuh", "parser_versions": dict(C.PARSER_VERSIONS), "run_id": run_id, "export": manifest, "policies": list(C.POLICIES), "captures": rows,
        "summary": {"captures_in_run": len(rows), "captures_with_wazuh_alerts": len(measured), "wazuh_alert_documents": sum(r["wazuh_alert_documents"] for r in rows),
                    "capture_recall": {v: {"reached_high_or_critical": sum(r["policies"][v]["reached_high_or_critical"] for r in measured), "of_captures_with_alerts": len(measured),
                                           "of_captures_in_run": len(rows)} for v in C.POLICIES},
                    "alerts_that_differ_between_1_4_and_1_5": sum(len(r["deltas_1_4_to_1_5"]) for r in rows),
                    "alerts_whose_priority_differs_between_1_4_and_1_6": sum(len(r["priority_changes_1_4_to_1_6"]) for r in rows)},
        "unescape_fix": {"status": "post_fix",
                         "reading": ("Computed AFTER lane DATA's fix (commit c11b633) for the windows_eventchannel decoder's JSON escaping (doubled backslashes, escaped quotes and newlines, leftover XML entities; "
                                     "2,686 of 12,268 values differed from the capture lines before the fix, 2,668 of them by doubled backslashes). The same export re-scored with the fixed normalizer; the report "
                                     "computed BEFORE the fix is kept beside it as real_data_through_wazuh_atomics-r1.pre_unescape_fix.json, never replaced.")},
        "scoring_context": "engine's own signals plus Wazuh's rule level and ATT&CK ids; no asset inventory, no threat intel, no tenant detection rules, no incidents",
        "reading": "The RuntimeBroker figure is a count of a recognisable pattern among flagged alerts (false-positive load), not a label; it is not part of precision or recall.",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", required=True, help="the replay run id (data/replay/<run>.alerts.jsonl)")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    out = a.out or (C.REPORT.parent / f"real_data_through_wazuh_{a.run}.json")
    rep = run(a.run)
    text = json.dumps(rep, indent=1, ensure_ascii=False) + "\n"
    if a.check:
        same = out.exists() and out.read_text("utf-8") == text
        print("through-wazuh report up to date" if same else "through-wazuh report is stale")
        return 0 if same else 1
    out.write_text(text, "utf-8")
    for r in rep["captures"]:
        p = r["policies"][C.POLICIES[0]]
        print(f"{r['dataset'][:60]:60s} wazuh={r['wazuh_alert_documents']:5d} alerts={r['product_alerts']:4d} flagged={p['flagged_alerts']:4d} docs_in_flagged={p['flagged_wazuh_documents']:4d} runtimebroker_docs={p['flagged_wazuh_documents_runtimebroker_pattern']:4d}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
