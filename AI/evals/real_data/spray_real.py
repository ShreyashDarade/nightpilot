"""The password-spray rule and the guessed-username grounding on a REAL spray: Splunk attack_data T1110.003 `purplesharp_remote_spray_xml` (PurpleSharp NTLM spray of 50 users in an attack_range lab, Windows
Security log; Apache-2.0), fetched by lane DATA with its sha256 in MANIFEST.json (source `bruteforce-capture`).

    python -m evals.real_data.spray_real [--out AI/evals/reports/real_data_spray.json] [--check]

This replaces the synthetic `spray_feed-v1` generator (retired: a generator of fake failed-authentication bursts). Ground truth is the capture's own documentation: the whole recording is one spray run, so a
capture-level question is asked and nothing is labelled per event: does the engine, under each policy, raise ANY alert of the capture to Medium or above, and does the opt-in spray pack
(`risk-policy-1.4+spray-signal-1.5`) change that? Events go through the `winlog` raw-event normalizer (the shape the rule runtime evaluates), are grouped into alerts by the product's fingerprint
(triagepilot.correlation.fingerprint_for) and scored by triagepilot.risk_engine.score. No scoring code is written here.

The grounding half (the property that no action may target a username seen only in guessed logins): over the capture's events as evidence records, how many of the usernames in failed logons are corroborated by
the product's own rule (triagepilot.model_gateway.grounding.corroborated_accounts: a user in an identity/asset record or in an event that is not guess-only) and how many are guess-only. A guess-only name must never be an
account-action target; this reports the real split, it does not itself run an investigation (that needs a model run).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "datasets"))

import real_inputs  # noqa: E402

from triagepilot.correlation import fingerprint_for  # noqa: E402
from triagepilot.model_gateway.grounding import corroborated_accounts, entity_values, is_guess_only_event  # noqa: E402
from triagepilot.normalization import PARSER_VERSIONS, normalize  # noqa: E402
from triagepilot.risk_engine import (  # noqa: E402
    POLICY_V1_4_VERSION,
    POLICY_V1_5_VERSION,
    POLICY_V1_6_VERSION,
    SPRAY_SIGNAL_PACK,
    get_policy,
    score,
)
from triagepilot_schemas import NormalizedEvent, ScoreInputs  # noqa: E402

REPORT = Path(__file__).resolve().parents[1] / "reports" / "real_data_spray.json"
SCHEMA = "real-data-spray-1"
TENANT = "tnt_spray"
COLUMNS = {
    "1.4": POLICY_V1_4_VERSION, "1.5": POLICY_V1_5_VERSION, "1.6": POLICY_V1_6_VERSION,
    "1.4+spray pack": f"{POLICY_V1_4_VERSION}+{SPRAY_SIGNAL_PACK}", "1.6+spray pack": f"{POLICY_V1_6_VERSION}+{SPRAY_SIGNAL_PACK}",
}
RANK = {p: i for i, p in enumerate(("informational", "low", "medium", "high", "critical"))}


def alerts() -> tuple[dict[str, list[NormalizedEvent]], int]:
    by_alert: dict[str, list[NormalizedEvent]] = {}
    n = 0
    for i, raw in enumerate(real_inputs.bruteforce_events()):
        n += 1
        res = normalize("winlog", raw, tenant_id=TENANT, raw_event_id=f"spray:{i}", event_id=f"spray:{i}")
        if res.event is not None:
            by_alert.setdefault(fingerprint_for(res.event, res.native_alert_id).value, []).append(res.event)
    return by_alert, n


def grounding(events: list[NormalizedEvent]) -> dict[str, Any]:
    records = [("event", {"entities": [{"kind": e.kind, "value": e.value} for e in ev.entities], "attack_techniques": ev.attack_techniques, "event_type": ev.event_type, "fields": ev.fields},
                f"{ev.title} {ev.fields.get('message', '')}") for ev in events]
    ok = corroborated_accounts(records)
    failed_users: set[str] = set()
    for source_type, fields, text in records:
        if is_guess_only_event(fields, text):
            failed_users |= {v.lower() for k, v in entity_values(fields, source_type) if k == "user"}
    return {"users_in_guess_only_events": len(failed_users), "of_them_corroborated_elsewhere": len(failed_users & ok), "guess_only": len(failed_users - ok),
            "accounts_corroborated_in_total": len(ok)}


def run() -> dict[str, Any]:
    by_alert, raw_n = alerts()
    events = [e for evs in by_alert.values() for e in evs]
    cols: dict[str, Any] = {}
    for label, version in COLUMNS.items():
        policy = get_policy(version)
        rows = []
        for fp, evs in by_alert.items():
            evs = sorted(evs, key=lambda e: (e.event_time, e.id))
            r = score(ScoreInputs(tenant_id=TENANT, alert_id=fp, events=evs), policy, computed_at=evs[-1].event_time)
            rows.append({"alert": fp[:12], "title": evs[0].title, "event_type": evs[0].event_type, "events": len(evs), "priority": r.priority.value, "score": r.score,
                         "spray_or_floor_reasons": [c for c in r.reason_codes if "spray" in c or c.startswith("override:")][:3], "reason_codes": r.reason_codes[:8]})
        top = max(rows, key=lambda x: RANK[x["priority"]])
        cols[label] = {"policy": version, "priority_counts": dict(sorted(Counter(r["priority"] for r in rows).items())), "highest_priority": top["priority"],
                       "reached_medium_or_above": RANK[top["priority"]] >= RANK["medium"], "alerts": sorted(rows, key=lambda x: -RANK[x["priority"]])[:6]}
    return {
        "schema": SCHEMA, "parser_versions": dict(PARSER_VERSIONS), "provenance": real_inputs.provenance("bruteforce-capture"),
        "ground_truth": "capture-level: the recording is one documented spray run (PurpleSharp NTLM spray of 50 users); nothing is labelled per event",
        "raw_events": raw_n, "alerts": len(by_alert), "events_by_type": dict(Counter(e.event_type for e in events)), "columns": cols, "grounding_on_the_capture": grounding(events),
        "reading": "Reported as found. The spray pack is opt-in (it is not part of any default policy); 'reached_medium_or_above' is the question it was designed to answer.",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    rep = run()
    text = json.dumps(rep, indent=1, ensure_ascii=False) + "\n"
    if a.check:
        same = a.out.exists() and a.out.read_text("utf-8") == text
        print("spray report up to date" if same else "spray report is stale")
        return 0 if same else 1
    a.out.write_text(text, "utf-8")
    for label, c in rep["columns"].items():
        print(f"{label:16s} alerts {c['priority_counts']} highest {c['highest_priority']}")
    print("grounding:", rep["grounding_on_the_capture"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
