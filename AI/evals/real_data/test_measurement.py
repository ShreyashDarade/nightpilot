"""The pre-registered ONE-SHOT measurement of the six held-out TEST captures (docs/audit/plan-AI.txt UPDATE 10, 13, 22-28).

    PYTHONPATH=AI python -m evals.real_data.test_measurement [--out AI/evals/reports/real_data_test_measurement.json]

Columns (registered): Wazuh-default x risk policy {1.4, 1.5, 1.6} x {no runtime, runtime + promoted pack}.
  * "no runtime"        = arm c (tnt_meas_c: the same raw winlog feed, no rules; the live tenant raised 0 alerts, so nothing is added to what Wazuh's own ruleset raised).
  * "runtime + pack"    = arm d (tnt_meas_d: 218 production Sigma rules promoted through the real API). Its rule alerts are the ones the PRODUCT stored; here they are rebuilt offline from lane DATA's export
                          (rule alert -> capture file + 0-based physical line) with the product's own rule_runtime.detection_event / rule_fingerprint and scored by triagepilot.risk_engine under each policy.
                          The offline rescoring is VALIDATED against the scores the live tenant stored at the 1.4 default (`validation`); only then are 1.5 / 1.6 figures read.
  * Wazuh-default       = the alerts Wazuh's own ruleset raised from the same events (lane DATA's through-Wazuh exports atomics-r1 and apt29d1-r2), through the Wazuh normalizer and the product's alert
                          fingerprint. NO Wazuh run exists for apt29_day2: that capture has no Wazuh-default column (stated, not filled in).
  Supplementary (labelled so): "runtime only" = arm d's alerts without the Wazuh ones.
An alert is FLAGGED when its priority is High or Critical under the policy. Wazuh alerts and rule alerts are different alerts (different fingerprints) and are scored independently: no incident formation
and no cross-source corroboration is modelled offline. Labels: the three notebook atomics are labelled by the Threat Hunter Playbook analytics (evals/real_data/playbook_queries.py); an alert is POSITIVE
when it holds an attacker event (Wazuh: tpReplaySource; rule alert: matched capture file:line). Proxylogon and the two APT29 days have capture-level recall only (the dataset documents the attack; no
event-level labels exist, and the APT29 emulation-plan step labels were not fetched).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evals.real_data import capture_recall as C
from evals.real_data import notebook_labelled as N
from evals.real_data import playbook_queries as Q
from evals.real_data import through_wazuh as TW

ROOT = Path(__file__).resolve().parents[3]
REPLAY = ROOT / "data" / "replay"
READBACK = REPLAY / "measure-live-readback.json"
OUT = Path(__file__).resolve().parents[1] / "reports" / "real_data_test_measurement.json"
SCHEMA = "real-data-test-measurement-1"
TENANT_D = "tnt_meas_d"
POLICIES = C.POLICIES
RUNS = {"c": ("measure-c", "measure-c-day2"), "d": ("measure-d", "measure-d-day2")}

# capture -> (dataset tag in the through-Wazuh exports and the replay manifests, Wazuh run id or None, capture-file name)
TEST = {
    "collection_host_msf_record_mic": ("mordor:collection_host_msf_record_mic", "atomics-r1"),
    "credential_access_host_rdp_interactive_taskmanager_lsass_dump": ("mordor:credential_access_host_rdp_interactive_taskmanager_lsass_dump", "atomics-r1"),
    "defense_evasion_host_covenant_lolbin_wuauclt_createremotethread": ("mordor:defense_evasion_host_covenant_lolbin_wuauclt_createremotethread", "atomics-r1"),
    "persistence_host_proxylogon_ssrf_rce_poc": ("mordor:persistence_host_proxylogon_ssrf_rce_poc", "atomics-r1"),
    "apt29_day1_apt29_evals_day1_manual": ("compound:apt29_day1_apt29_evals_day1_manual", "apt29d1-r2"),
    "apt29_day2_apt29_evals_day2_manual": ("compound:apt29_day2_apt29_evals_day2_manual", None),
}
NOTEBOOK_OF = {cap: nb for nb, cap in Q.CAPTURE_OF.items()}


@dataclass(frozen=True)
class RuleMeta:
    """The real rule's metadata as the API returned it (read-only), in the attribute names rule_runtime.detection_event reads."""

    id: str
    version: int
    sigma_id: str
    level: str
    title: str
    techniques: list[str]


def read_jsonl(path: Path, manifest_path: Path) -> list[dict[str, Any]]:
    raw = path.read_bytes()
    man = json.loads(manifest_path.read_text("utf-8"))
    if hashlib.sha256(raw).hexdigest() != man["sha256"]:
        raise ValueError(f"{path.name}: sha256 differs from its manifest")
    return [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]


def capture_paths() -> dict[str, Path]:
    out: dict[str, Path] = {}
    mordor = C.real_inputs.mordor_sets()
    compound = C.real_inputs.compound_sets()
    for cap, (tag, _) in TEST.items():
        out[cap] = mordor[cap] if tag.startswith("mordor:") else compound[cap][0]
    return out


def read_lines(path: Path, wanted: set[int]) -> dict[int, dict[str, Any]]:
    """Physical 0-based line -> parsed raw event, for the wanted lines only (the same counting replay.read_events uses)."""
    out: dict[int, dict[str, Any]] = {}
    for n, doc in C.replay.read_events(path):
        if n in wanted:
            out[n] = doc
    return out


def rebuild_runtime_alerts(rows: list[dict[str, Any]], rules: dict[str, RuleMeta], paths: dict[str, Path]) -> dict[str, dict[str, Any]]:
    """fingerprint -> {events, rule, capture, keys}. Detection events are built by the product's own functions from the winlog-normalized capture line each export row names."""
    from triagepilot_api.detection import rule_runtime as RR

    by_file: dict[str, set[int]] = defaultdict(set)
    for r in rows:
        by_file[r["capture_file"]].add(r["capture_line"])
    path_of = {p.name: p for p in paths.values()}
    raws: dict[tuple[str, int], dict[str, Any]] = {}
    for fname, lines in by_file.items():
        for n, doc in read_lines(path_of[fname], lines).items():
            raws[(fname, n)] = doc
    alerts: dict[str, dict[str, Any]] = {}
    missing = 0
    for r in sorted(rows, key=lambda x: (x["matched_event_time"], x["rule_id"], x["capture_line"])):
        doc = raws.get((r["capture_file"], r["capture_line"]))
        if doc is None:
            missing += 1
            continue
        eid = f"{r['capture_file']}:{r['capture_line']}"
        ev = C.normalize("winlog", doc, tenant_id=C.TENANT, raw_event_id=eid, event_id=eid).event
        if ev is None:
            missing += 1
            continue
        meta = rules[r["rule_id"]]
        rule = RuleMeta(meta.id, meta.version, meta.sigma_id, r["level"], meta.title, meta.techniques)
        dev = RR.detection_event(ev, rule, f"rt:{eid}:{rule.id}")  # type: ignore[arg-type]
        fp = RR.rule_fingerprint(rule, ev)  # type: ignore[arg-type]
        a = alerts.setdefault(fp.value, {"fingerprint": fp.value, "events": [], "rule": rule, "captures": set(), "event_caps": [], "keys": set(), "stored_alert_ids": set(), "rows": 0})
        a["events"].append(dev)
        a["captures"].add(r["capture_dataset"])
        a["event_caps"].append(r["capture_dataset"])
        a["keys"].add(eid)
        a["stored_alert_ids"].add(r["alert_id"])
        a["rows"] += 1
    return {"alerts": alerts, "rows_not_rebuilt": missing}  # type: ignore[return-value]


def score(alerts: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    by_fp = {fp: a["events"] for fp, a in alerts.items()}
    return C.score_alerts(by_fp)


def validate(alerts: dict[str, dict[str, Any]], scored: dict[str, dict[str, Any]], stored: list[dict[str, Any]]) -> dict[str, Any]:
    """Offline 1.4 rescoring against what the live tenant stored (priority, score, completeness, reason codes of every component)."""
    p14 = scored[POLICIES[0]]
    by_fp = {s["detail"]["fingerprint"]: s for s in stored}
    rows, ok_pri, ok_score, ok_comp = [], 0, 0, 0
    only_offline = sorted(set(alerts) - set(by_fp))
    only_stored = sorted(set(by_fp) - set(alerts))
    for fp, s in by_fp.items():
        if fp not in p14:
            continue
        st = s["detail"]["score"]
        off = p14[fp]
        same_pri = st["priority"] == off["priority"]
        same_score = abs(float(st["score"]) - float(off["score"])) < 0.005
        # component values and reason codes (the evidence-id lists of multi-event alerts are not compared: the product's reproduce endpoint also differs only there for 5 alerts)
        comp = {c["name"]: (c["value"], tuple(c["reason_codes"])) for c in st["components"]}
        ok_c = sorted(off["reason_codes"]) == sorted(st["reason_codes"]) and abs(float(st["completeness"]) - float(off["completeness"])) < 0.005
        ok_pri += same_pri
        ok_score += same_score
        ok_comp += ok_c
        if not (same_pri and same_score and ok_c):
            rows.append({"alert": s["summary"]["id"], "title": s["summary"]["title"], "occurrences": s["summary"]["occurrence_count"], "stored": {"priority": st["priority"], "score": st["score"], "completeness": st["completeness"]},
                         "offline": {"priority": off["priority"], "score": off["score"], "completeness": off["completeness"]}, "components_stored": {k: v[0] for k, v in comp.items()}})
    n = len(by_fp)
    return {"stored_alerts": n, "offline_alerts": len(alerts), "matched_by_fingerprint": n - len(only_stored), "priority_equal": ok_pri, "score_equal_to_0.005": ok_score, "components_reason_codes_and_completeness_equal": ok_comp,
            "fingerprints_only_offline": only_offline, "fingerprints_only_stored": only_stored, "differences": rows,
            "stored_policy_versions": dict(Counter(s["detail"]["score"]["policy_version"] for s in stored))}


def wazuh_alerts(run: str, tag: str) -> tuple[dict[str, dict[str, Any]], int]:
    hits, _ = TW.read_export(run)
    mine = [h for h in hits if TW.dataset_of(h) == tag]
    by_alert: dict[str, list[Any]] = {}
    keys: dict[str, set[str]] = defaultdict(set)
    rb: dict[str, int] = defaultdict(int)
    for h in mine:
        res = C.normalize("wazuh", h["_source"], tenant_id=C.TENANT, raw_event_id=h["_id"], event_id=h["_id"])
        if res.event is None:
            continue
        fp = C.fingerprint_for(res.event, res.native_alert_id).value
        by_alert.setdefault(fp, []).append(res.event)
        k = TW.doc_source(h["_source"])
        if k:
            keys[fp].add(k)
        rb[fp] += TW.runtimebroker(h["_source"])
    return {fp: {"fingerprint": fp, "events": evs, "keys": keys[fp], "runtimebroker_docs": rb[fp]} for fp, evs in by_alert.items()}, len(mine)


def cell(alerts: dict[str, dict[str, Any]], scored: dict[str, dict[str, Any]], version: str, labels: set[str] | None, include: set[str]) -> dict[str, Any]:
    rows = scored[version]
    sel = {fp: a for fp, a in alerts.items() if fp in include}
    flagged = {fp for fp in sel if rows[fp]["priority"] in C.HIGH_OR_ABOVE}
    out: dict[str, Any] = {"alerts": len(sel), "priority_counts": dict(sorted(Counter(rows[fp]["priority"] for fp in sel).items())), "flagged_alerts": len(flagged), "reached_high_or_critical": bool(flagged)}
    if labels is not None:
        positive = {fp for fp, a in sel.items() if a["keys"] & labels}
        flagged_keys = set().union(*(sel[fp]["keys"] for fp in flagged)) if flagged else set()
        covered = set().union(*(a["keys"] for a in sel.values())) if sel else set()
        out.update({
            "positive_alerts": len(positive), "flagged_positive_alerts": len(flagged & positive),
            "precision": N._ratio(len(flagged & positive), len(flagged)), "recall": N._ratio(len(flagged & positive), len(positive)), "prevalence": N._ratio(len(positive), len(sel)),
            "attacker_events": {"labelled": len(labels), "in_any_alert": len(labels & covered), "in_a_flagged_alert": len(labels & flagged_keys), "not_in_any_alert": len(labels - covered), "not_in_a_flagged_alert": len(labels - flagged_keys)},
        })
    return out


def isolate(alerts: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The same rule alerts as if every capture had been fed to its own fresh tenant: an alert that holds events of two captures is split in two (the live tenant merged them: one alert per rule and host)."""
    out: dict[str, dict[str, Any]] = {}
    for fp, a in alerts.items():
        for tag in a["captures"]:
            idx = [i for i, c in enumerate(a["event_caps"]) if c == tag]
            evs = [a["events"][i] for i in idx]
            out[f"{fp}|{tag}"] = {**a, "events": evs, "keys": {e.raw_event_id for e in evs}, "rows": len(evs), "captures": {tag}, "event_caps": [tag] * len(evs)}
    return out


def per_capture(r_alerts: dict[str, dict[str, Any]], r_scored: dict[str, dict[str, Any]], exports: dict[str, Any], rows_by_arm: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    captures: dict[str, Any] = {}
    for cap, (tag, wrun) in TEST.items():
        labels = TW.attacker_sources(NOTEBOOK_OF[cap], cap) if cap in NOTEBOOK_OF else None
        w_alerts, w_docs = wazuh_alerts(wrun, tag) if wrun else ({}, 0)
        w_scored = C.score_alerts({fp: a["events"] for fp, a in w_alerts.items()}) if w_alerts else {v: {} for v in POLICIES}
        mine_r = {fp: a for fp, a in r_alerts.items() if tag in a["captures"]}

        def rows_in(a: dict[str, Any], tag: str = tag) -> int:
            return sum(1 for c in a["event_caps"] if c == tag)

        entry: dict[str, Any] = {"capture": cap, "dataset_tag": tag, "events_sent": exports["measure-d"]["per_capture"].get(tag, exports["measure-d-day2"]["per_capture"].get(tag, {})).get("events_sent"),
                                 "wazuh_run": wrun, "wazuh_alert_documents": w_docs if wrun else None, "wazuh_default_column": "measured" if wrun else "NOT MEASURED: no Wazuh run exists for this capture",
                                 "ground_truth": ("analytic-defined: OTRF Threat Hunter Playbook " + NOTEBOOK_OF[cap]) if labels is not None else "capture-level only (the dataset documents the attack; no event-level labels)",
                                 "runtime_findings_rows": sum(rows_in(a) for a in mine_r.values()), "runtime_alerts": len(mine_r), "arm_c_rule_alert_rows": sum(1 for r in rows_by_arm["c"] if r["capture_dataset"] == tag),
                                 "runtime_alerts_spanning_two_captures": sum(1 for a in mine_r.values() if len(a["captures"]) > 1),
                                 "runtime_alert_titles": sorted({a["rule"].title for a in mine_r.values()}), "policies": {}}
        for v in POLICIES:
            sc_w, sc_r = w_scored.get(v, {}), r_scored[v]
            both = {**dict(w_alerts), **mine_r}
            both_scored = {v: {**sc_w, **{fp: sc_r[fp] for fp in mine_r}}}
            entry["policies"][v] = {
                "wazuh_default__no_runtime": cell(w_alerts, {v: sc_w}, v, labels, set(w_alerts)) if wrun else None,
                "runtime_only__supplementary": cell(mine_r, {v: sc_r}, v, labels, set(mine_r)),
                "wazuh_default__plus_runtime_pack": cell(both, both_scored, v, labels, set(both)) if wrun else None,
            }
            if wrun:
                flagged_w = [fp for fp, r in sc_w.items() if r["priority"] in C.HIGH_OR_ABOVE]
                entry["policies"][v]["wazuh_flagged_documents"] = sum(len(w_alerts[fp]["events"]) for fp in flagged_w)
                entry["policies"][v]["wazuh_flagged_documents_runtimebroker_pattern"] = sum(w_alerts[fp]["runtimebroker_docs"] for fp in flagged_w)
            flagged_r = [fp for fp in mine_r if sc_r[fp]["priority"] in C.HIGH_OR_ABOVE]
            entry["policies"][v]["runtime_flagged_findings"] = sum(rows_in(mine_r[fp]) for fp in flagged_r)
            entry["policies"][v]["runtime_flagged_rules"] = sorted({mine_r[fp]["rule"].title for fp in flagged_r})
        entry["runtime_priority_changes_1_4_to_1_6"] = [{"title": a["rule"].title, "before": r_scored[POLICIES[0]][fp]["priority"], "after": r_scored[POLICIES[2]][fp]["priority"], "occurrences": rows_in(a)}
                                                        for fp, a in mine_r.items() if r_scored[POLICIES[0]][fp]["priority"] != r_scored[POLICIES[2]][fp]["priority"]]
        captures[cap] = entry
    return captures


def summarize(captures: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for v in POLICIES:
        s: dict[str, Any] = {}
        for col in ("wazuh_default__no_runtime", "runtime_only__supplementary", "wazuh_default__plus_runtime_pack"):
            have = [c for c in captures.values() if c["policies"][v][col] is not None]
            k = sum(c["policies"][v][col]["reached_high_or_critical"] for c in have)
            s[col] = {"capture_recall": N._ratio(k, len(have)), "captures_measured": [c["capture"] for c in have], "flagged_alerts_total": sum(c["policies"][v][col]["flagged_alerts"] for c in have),
                      "alerts_total": sum(c["policies"][v][col]["alerts"] for c in have)}
            if col == "runtime_only__supplementary":  # like for like: the same captures that have a Wazuh column
                same = [c for c in have if c["wazuh_run"]]
                s["runtime_only__on_the_5_captures_with_a_wazuh_run"] = {"capture_recall": N._ratio(sum(c["policies"][v][col]["reached_high_or_critical"] for c in same), len(same)),
                                                                         "flagged_alerts_total": sum(c["policies"][v][col]["flagged_alerts"] for c in same), "alerts_total": sum(c["policies"][v][col]["alerts"] for c in same)}
            lab = [c for c in have if c["policies"][v][col].get("positive_alerts") is not None]
            if lab:
                fl = sum(c["policies"][v][col]["flagged_alerts"] for c in lab)
                tp = sum(c["policies"][v][col]["flagged_positive_alerts"] for c in lab)
                pos = sum(c["policies"][v][col]["positive_alerts"] for c in lab)
                s[col]["labelled_alert_level"] = {"captures": [c["capture"] for c in lab], "precision": N._ratio(tp, fl), "recall": N._ratio(tp, pos),
                                                  "reading": "fewer than ~3 labelled positive alerts: not enough to conclude" if pos < 3 else "n is small; read the intervals"}
        summary[v] = s
    return summary


def run(out: Path) -> dict[str, Any]:
    rb = json.loads(READBACK.read_text("utf-8"))
    td, tc = rb["tenants"][TENANT_D], rb["tenants"]["tnt_meas_c"]
    rules = {r["id"]: RuleMeta(r["id"], int(r["version"]), r["sigma_id"], "", r["title"], list(r.get("techniques") or [])) for r in td["rules"]}
    exports: dict[str, Any] = {}
    rows_by_arm: dict[str, list[dict[str, Any]]] = {}
    for arm, runs in RUNS.items():
        rows: list[dict[str, Any]] = []
        for run_id in runs:
            part = read_jsonl(REPLAY / f"{run_id}.rule-alerts.jsonl", REPLAY / f"{run_id}.rule-alerts.manifest.json")
            man = json.loads((REPLAY / f"{run_id}.rule-alerts.manifest.json").read_text("utf-8"))
            exports[run_id] = {"rows": len(part), "sha256": man["sha256"], "per_capture": man["per_capture"], "notes": man.get("notes"), "feed_interruptions": man.get("feed_interruptions")}
            rows += part
        rows_by_arm[arm] = rows
    paths = capture_paths()
    built = rebuild_runtime_alerts(rows_by_arm["d"], rules, paths)
    r_alerts = built["alerts"]
    r_scored = score(r_alerts)
    validation = validate(r_alerts, r_scored, td["alerts"])
    validation["rows_not_rebuilt"] = built["rows_not_rebuilt"]
    validation["live_tenant_alerts_arm_c"] = tc["alerts_listed"]
    captures = per_capture(r_alerts, r_scored, exports, rows_by_arm)
    iso = isolate(r_alerts)
    captures_isolated = per_capture(iso, score(iso), exports, rows_by_arm)
    shared = sorted({a["rule"].title + " @ " + ",".join(sorted(t.split(":")[1][:10] for t in a["captures"])) for a in r_alerts.values() if len(a["captures"]) > 1})
    summary = {"product_view": summarize(captures), "isolated_view": summarize(captures_isolated)}
    return {
        "schema": SCHEMA, "registered_in": "docs/audit/plan-AI.txt UPDATE 10, 13, 22-28", "columns": "Wazuh-default x {1.4, 1.5, 1.6} x {no runtime (arm c), runtime + promoted pack (arm d)}; runtime-only is supplementary",
        "policies": list(POLICIES), "parser_versions": dict(C.PARSER_VERSIONS), "normalizer_module": str(Path(sys.modules["triagepilot.normalization"].__file__).resolve()), "tenants": {"no_runtime": "tnt_meas_c", "runtime_pack": TENANT_D}, "exports": exports,
        "readback": {"file": READBACK.name, "sha256": hashlib.sha256(READBACK.read_bytes()).hexdigest(), "live_reads": "read-only GETs; no writes",
                     "tnt_meas_d": {"alerts": td["alerts_listed"], "rules": len(td["rules"])}, "tnt_meas_c": {"alerts": tc["alerts_listed"]}},
        "validation_offline_vs_stored_at_1_4": validation, "alerts_spanning_two_captures": shared, "captures": captures, "summary": summary, "captures_isolated": captures_isolated,
        "scoring_context": "engine's own signals plus the source's level and ATT&CK ids; no asset inventory, no threat intel, no incidents, no cross-source corroboration (Wazuh alerts and rule alerts are scored independently)",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args(argv)
    rep = run(a.out)
    a.out.write_text(json.dumps(rep, indent=1, ensure_ascii=False, default=str) + "\n", "utf-8")
    v = rep["validation_offline_vs_stored_at_1_4"]
    print(f"wrote {a.out}")
    print(f"validation: stored {v['stored_alerts']} offline {v['offline_alerts']} | priority equal {v['priority_equal']} | score equal {v['score_equal_to_0.005']} | components equal {v['components_reason_codes_and_completeness_equal']} | differences {len(v['differences'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
