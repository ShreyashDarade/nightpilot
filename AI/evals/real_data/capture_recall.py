"""Real-data evaluation, step 1: CAPTURE-LEVEL RECALL and the page-rate figure on real public attack captures, policy 1.4 against 1.5.

    python -m evals.real_data.capture_recall [--metadata-dir DIR] [--out AI/evals/reports/real_data_capture_recall.json] [--check]

Inputs are the checksum-verified datasets in data/datasets, read through scripts/datasets/real_inputs.py (it never generates or samples):
  * OTRF Security-Datasets "atomic" captures (one real attack run each, Windows telemetry): the capture is labelled by the dataset's own metadata YAML with the ATT&CK technique(s) of
    the attack it contains ("documented technique"). That is the ONLY ground truth used here.
  * EVTX-ATTACK-SAMPLES (attack-only samples): recall only.
The path an event takes is the product's own: dataset line -> scripts/datasets/replay.to_alert (the exact mapping the live stack ingests) -> the Wazuh normalizer -> alerts grouped by the
product's fingerprint (triagepilot.correlation.fingerprint_for) -> triagepilot.risk_engine.score under each policy. No scoring code is written here.

What is measured, and under which names:
  capture_recall                 1 if at least one alert of the capture reaches High or Critical, else 0; over the captures that are measured. WEAK ON ITS OWN: an engine that paged everything would
                                 score 1.0, which is why the page-rate figures are reported beside it.
  pages_per_1000_alerts          NOT computed offline. The product pages per INCIDENT (a correlated set of alerts), and correlation is bounded by database state (fan-out and component caps).
                                 It is measured on the live stack (replay into a scan tenant, read the incidents' paged flag), in a separate report.
  critical_alerts_per_1000_alerts  the OFFLINE lower bound: an alert that is Critical on its own pages as a one-alert incident (detection/incidents.py), chain scoring can only add pages.
  high_or_critical_alerts_per_1000_alerts  the same for High and above (the review queue's load).
  event-level precision          "not measurable with this ground truth": the metadata names the attack, not which events belong to it. Step 2 labels three captures through the
                                 Threat Hunter Playbook queries; nothing is inferred here from the clock, from event content or from Sigma matches (those would be circular).
Replayed alerts carry no ATT&CK ids (replay.to_alert emits no rule.mitre), so the engine reports no technique for them; the documented technique is therefore compared with what the engine
reported only as "engine_reported_technique_ids": 0 is a finding, not an error.

Policy 1.5 differs from 1.4 only through revoked ATT&CK ids, so identical scores are expected wherever no technique id is present. Every alert whose priority, score or reason codes differ
between the two is listed in `deltas` (no sampling); an empty list is the result.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "datasets"))  # real_inputs / replay live in scripts/datasets (pytest gets the same path from pyproject)

import real_inputs  # noqa: E402
import replay  # noqa: E402

from triagepilot.correlation import fingerprint_for  # noqa: E402
from triagepilot.normalization import PARSER_VERSIONS, normalize  # noqa: E402
from triagepilot.risk_engine import (  # noqa: E402
    POLICY_V1_4_VERSION,
    POLICY_V1_5_VERSION,
    POLICY_V1_6_VERSION,
    get_policy,
    score,
)
from triagepilot_schemas import NormalizedEvent, ScoreInputs  # noqa: E402

REPORT = Path(__file__).resolve().parents[1] / "reports" / "real_data_capture_recall.json"
POLICIES = (POLICY_V1_4_VERSION, POLICY_V1_5_VERSION, POLICY_V1_6_VERSION)  # 1.6 is the risk-policy of UPDATE 12 (frozen before any measurement); 1.4 and 1.5 stay beside it
HIGH_OR_ABOVE = {"high", "critical"}
TENANT = "tnt_eval"
SCHEMA = "real-data-capture-recall-1"
REPLAY_MODE = "direct"  # events become alert documents in scripts/datasets/replay.to_alert, bypassing the Wazuh manager's ruleset; a "through_wazuh" mode is to be added beside it
HEADLINE = "direct replay buckets all events of one type per host into one alert; attacker events are diluted; 3 Security event ids (4656, 4663, 4657) unmapped. This measures the replay path, not detection quality with Wazuh's ruleset."


def _ts(raw: dict[str, Any]) -> datetime | None:
    return replay.parse_ts(raw.get("@timestamp") or raw.get("EventTime") or "")


def capture_alerts(name: str, events: Iterator[dict[str, Any]]) -> tuple[dict[str, list[NormalizedEvent]], dict[str, int]]:
    """Real dataset events -> alerts, the product's way. Returns (fingerprint -> events, how many events fell away at each step)."""
    counts = {"events": 0, "no_timestamp": 0, "not_an_alert_in_replay": 0, "normalize_failed": 0, "normalized": 0}
    by_alert: dict[str, list[NormalizedEvent]] = {}
    for i, raw in enumerate(events):
        counts["events"] += 1
        ts = _ts(raw)
        if ts is None:
            counts["no_timestamp"] += 1
            continue
        alert = replay.to_alert(raw, dataset=name, src=name, line=i, ts=ts, original=ts.isoformat())
        if alert is None:
            counts["not_an_alert_in_replay"] += 1  # replay's INTERESTING filter: the event is not something a SIEM rule would raise
            continue
        res = normalize("wazuh", alert[0], tenant_id=TENANT, raw_event_id=f"{name}:{i}", event_id=f"{name}:{i}")
        if res.event is None:
            counts["normalize_failed"] += 1
            continue
        counts["normalized"] += 1
        by_alert.setdefault(fingerprint_for(res.event, res.native_alert_id).value, []).append(res.event)
    return by_alert, counts


def score_alerts(by_alert: dict[str, list[NormalizedEvent]]) -> dict[str, dict[str, Any]]:
    """policy version -> {alert fingerprint -> {priority, score, completeness, reason_codes}}. The computed_at is the alert's last event time so the result is deterministic."""
    out: dict[str, dict[str, Any]] = {}
    for version in POLICIES:
        policy = get_policy(version)
        rows: dict[str, Any] = {}
        for fp, evs in by_alert.items():
            evs = sorted(evs, key=lambda e: (e.event_time, e.id))
            r = score(ScoreInputs(tenant_id=TENANT, alert_id=fp, events=evs), policy, computed_at=evs[-1].event_time)
            rows[fp] = {"priority": r.priority.value, "score": r.score, "completeness": r.completeness, "reason_codes": list(r.reason_codes), "missing_inputs": list(r.missing_inputs)}
        out[version] = rows
    return out


def _rel(url: str) -> str:
    """The dataset's path inside the OTRF repo, whatever branch or commit the URL names (the metadata YAML links `master`, the manifest pins a commit)."""
    return url.split("/datasets/", 1)[-1]


def _set_name(url: str) -> str:
    """real_inputs' name for a manifest URL: datasets/atomic/windows/<tactic>/<scope>/<name>.zip -> <tactic>_<scope>_<name>."""
    return _rel(url).removeprefix("atomic/windows/").removesuffix(".zip").replace("/", "_")


def documented_techniques(urls: list[str], metadata_dir: Path | None) -> dict[str, Any]:
    """The ATT&CK technique(s) the dataset's own metadata YAML documents for this capture: found by an EXACT match of the capture's download URL against the YAML's `files:` links."""
    if metadata_dir is None or not metadata_dir.is_dir():
        return {"status": "metadata_not_fetched"}
    import yaml

    for path in sorted(metadata_dir.glob("*.yaml")):
        raw = path.read_bytes()
        doc = yaml.safe_load(raw)
        links = {_rel(str(f.get("link", "")).strip()) for f in (doc.get("files") or []) if isinstance(f, dict)}
        if any(_rel(u) in links for u in urls):
            techs = []
            for m in doc.get("attack_mappings") or []:
                sub = str(m.get("sub-technique") or "").strip()
                techs.append(f"{m['technique']}.{sub}" if sub else str(m["technique"]))
            return {"status": "documented", "yaml": path.name, "yaml_sha256": hashlib.sha256(raw).hexdigest(), "title": doc.get("title"), "techniques": techs}
    return {"status": "no_exact_yaml"}


def priority_changes(by_alert: dict[str, list[NormalizedEvent]], a: dict[str, Any], b: dict[str, Any]) -> list[dict[str, Any]]:
    """Every alert whose PRIORITY differs between two policies' scorings of the same alerts (no sampling)."""
    return [{"alert": fp, "title": by_alert[fp][0].title, "before": a[fp]["priority"], "after": b[fp]["priority"], "score_before": a[fp]["score"], "score_after": b[fp]["score"],
             "reason_codes_after": [c for c in b[fp]["reason_codes"] if c.startswith(("uncorroborated", "corroborated", "repeated", "missing:"))][:6]} for fp in a if a[fp]["priority"] != b[fp]["priority"]]


def summarize_capture(name: str, kind: str, events: Iterator[dict[str, Any]], urls: list[str], metadata_dir: Path | None) -> dict[str, Any]:
    by_alert, counts = capture_alerts(name, events)
    scored = score_alerts(by_alert)
    n = len(by_alert)
    per_policy: dict[str, Any] = {}
    for version, rows in scored.items():
        pri = Counter(r["priority"] for r in rows.values())
        crit, high = pri.get("critical", 0), pri.get("critical", 0) + pri.get("high", 0)
        per_policy[version] = {
            "priority_counts": dict(sorted(pri.items())), "reached_high_or_critical": high > 0,
            "critical_alerts_per_1000_alerts": round(1000 * crit / n, 2) if n else None,
            "high_or_critical_alerts_per_1000_alerts": round(1000 * high / n, 2) if n else None,
        }
    a, b, c16 = (scored[v] for v in POLICIES)
    deltas = [{"alert": fp, "title": by_alert[fp][0].title, "techniques": sorted({t for e in by_alert[fp] for t in e.attack_techniques}),
               "before": {k: a[fp][k] for k in ("priority", "score", "reason_codes")}, "after": {k: b[fp][k] for k in ("priority", "score", "reason_codes")}}
              for fp in a if a[fp]["priority"] != b[fp]["priority"] or a[fp]["score"] != b[fp]["score"] or a[fp]["reason_codes"] != b[fp]["reason_codes"]]
    engine_ids = Counter(t for evs in by_alert.values() for e in evs for t in e.attack_techniques)
    return {
        "capture": name, "kind": kind, "documented": documented_techniques(urls, metadata_dir), "event_counts": counts, "alerts": n,
        "engine_reported_technique_ids": sum(engine_ids.values()), "engine_reported_techniques": dict(sorted(engine_ids.items())),
        "policies": per_policy, "deltas_1_4_to_1_5": deltas, "priority_changes_1_4_to_1_6": priority_changes(by_alert, a, c16),
    }


def run(metadata_dir: Path | None) -> dict[str, Any]:
    mordor_urls = list(real_inputs.source("otrf-mordor").urls)
    captures: list[dict[str, Any]] = []
    for name in sorted(real_inputs.mordor_sets()):
        urls = [u for u in mordor_urls if _set_name(u) == name]
        captures.append(summarize_capture(name, "otrf-mordor", real_inputs.mordor_events(name), urls, metadata_dir))
    evtx: list[dict[str, Any]] = []
    for name in sorted(real_inputs.evtx_sets()):
        evtx.append(summarize_capture(name, "evtx-attack", real_inputs.evtx_events(name), [], None))
    measured = [c for c in captures if c["alerts"]]
    out: dict[str, Any] = {
        "schema": SCHEMA, "replay_mode": REPLAY_MODE, "parser_versions": dict(PARSER_VERSIONS), "headline": HEADLINE, "policies": list(POLICIES),
        "provenance": {k: real_inputs.provenance(k) for k in ("otrf-mordor", "evtx-attack")},
        "scoring_context": {
            "asset_criticality": "none supplied (no asset inventory): the asset_criticality component is a missing input",
            "threat_intel": "none: abuse.ch needs the user's key, so no IP/domain/hash feed exists; CISA KEV and ATT&CK carry no indicators for these events",
            "tenant_detection_rules": "none: no Sigma or custom rule is applied, so no alert carries an ATT&CK id (replay emits no rule.mitre)",
            "alert_grouping": "triagepilot.correlation.fingerprint_for, as the product groups events into alerts; incidents are NOT formed offline",
            "replay_filter": "replay.to_alert raises an alert only for the (channel, event id) pairs in scripts/datasets/windows_event_rules.json; every other event is counted under not_an_alert_in_replay",
            "reading": "these captures were scored by the engine's own signals only; a miss here is a statement about THIS configuration, not about the product with detection rules and intel loaded",
        },
        "ground_truth": "capture-level: the dataset's own metadata YAML names the attack; no event-level labels exist (event-level precision: not measurable with this ground truth)",
        "otrf_mordor": captures, "evtx_attack": evtx,
        "summary": {
            "captures_listed": len(captures), "captures_with_alerts": len(measured),
            "capture_recall": {v: {"reached_high_or_critical": sum(c["policies"][v]["reached_high_or_critical"] for c in measured), "of": len(measured)} for v in POLICIES},
            "evtx_recall_only": {v: {"reached_high_or_critical": sum(c["policies"][v]["reached_high_or_critical"] for c in evtx if c["alerts"]), "of": sum(1 for c in evtx if c["alerts"])} for v in POLICIES},
            "alerts_that_differ_between_1_4_and_1_5": sum(len(c["deltas_1_4_to_1_5"]) for c in [*captures, *evtx]),
            "alerts_whose_priority_differs_between_1_4_and_1_6": sum(len(c["priority_changes_1_4_to_1_6"]) for c in [*captures, *evtx]),
            "events_total": sum(c["event_counts"]["events"] for c in [*captures, *evtx]),
            "alerts_total": sum(c["alerts"] for c in [*captures, *evtx]),
        },
        "not_measured": [
            {"capture": "empire_dcom_shellwindows", "reason": "two pcap files, no events, and no exact metadata YAML (the nearest YAML describes the _stager files)"},
            {"measure": "pages_per_1000_alerts", "reason": "the product pages per incident; measured live (replay into a scan tenant), not offline"},
            {"measure": "event_level_precision", "reason": "not measurable with this ground truth (see step 2 for the three notebook-labelled captures)"},
        ],
    }
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--metadata-dir", type=Path, help="directory holding the fetched Mordor metadata YAML files (from the dataset fetcher)")
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--check", action="store_true", help="fail if the written report differs from a fresh run (deterministic)")
    a = ap.parse_args(argv)
    rep = run(a.metadata_dir)
    text = json.dumps(rep, indent=1, ensure_ascii=False) + "\n"
    if a.check:
        same = a.out.exists() and a.out.read_text("utf-8") == text
        print("real-data capture-recall report up to date" if same else "real-data capture-recall report is stale")
        return 0 if same else 1
    a.out.write_text(text, "utf-8")
    s = rep["summary"]
    print(f"wrote {a.out} | captures with alerts {s['captures_with_alerts']}/{s['captures_listed']} | events {s['events_total']} alerts {s['alerts_total']} | 1.4 vs 1.5 differ on {s['alerts_that_differ_between_1_4_and_1_5']} alerts")
    for v, r in s["capture_recall"].items():
        print(f"  capture_recall {v}: {r['reached_high_or_critical']}/{r['of']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
