"""Finds, for the live rule-runtime spec, a REAL SigmaHQ rule and REAL Mordor attack events it matches. Nothing is generated.

Prints one JSON object on stdout:
  rule_yaml   the SigmaHQ rule exactly as published (the spec gives it a fresh id and title, as the other rule specs do)
  hits        two Wazuh-shaped alerts of one capture and one host that the rule matches (replay.py's direct mapping of the real Mordor events)
  miss        a real alert of the same event type that the rule does not match
  capture     the Mordor capture the events come from
  sigma_path  the rule's path in the SigmaHQ dataset
Same selection as tests/contract/test_api_rule_runtime.py::_pair (lane API's real-data contract test): the first medium-or-higher stable/test SigmaHQ Windows rule that the
product's own validator, engine and normalizer accept and that matches a real event twice on one host. The events come from the DEV atomics only: the TEST captures of lane AI's
pre-registration (docs/audit/plan-AI.txt UPDATE 10) are refused by name, the same list lane AI's fixture generator uses (AI/evals/real_data/rule_fixtures.py), so no e2e check
ever draws events from the held-out set.

The choice of pair is made against the working tree's engine, which may be NEWER than the deployed stack (an uncommitted normalizer change, say): with --candidates N the spec gets N distinct rules and asks the live API which one it matches.

Run with the repository's Python (``.venv``). ``--host NAME`` renames the capture's host in every string of the alerts (the captures name hosts like ``WORKSTATION5``), so the alert
for this run is new and the spec repeats on one stack; the renamed alerts are checked again against the rule before they are printed, and the spec fails if they no longer match.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "datasets"))
sys.path.insert(0, str(ROOT / "AI"))

from evals.real_data.rule_fixtures import TEST_CAPTURES, assert_no_test_capture, pool_files  # noqa: E402 - one list of TEST captures for every test, owned by lane AI

POOLS = ("dev_atomics", "atomics_wider", "evtx_all")  # DEV split first, then the other OTRF atomic sets and EVTX-ATTACK-SAMPLES; never a TEST capture
BUDGET_S = 200  # stop scanning and take the best candidate found so far
PER_SET = 20000


def refuse_test_captures(names) -> None:
    bad = sorted(n for n in names if any(n == t or n.endswith(t) for t in TEST_CAPTURES))
    if bad:
        raise ValueError(f"a test may not draw events from a TEST capture: {bad}")


def set_alerts(name: str, path: Path, replay) -> list[dict]:
    """The capture's events as Wazuh-shaped alerts (replay.py's direct mapping), re-timed so the capture's last event is now; the highest-level PER_SET, chronological."""
    from datetime import UTC, datetime

    evs = [(n, e, ts) for n, e in replay.read_events(path) if (ts := replay.parse_ts(str(e.get("@timestamp") or e.get("TimeCreated") or str(e.get("EventTime", "")).replace(" ", "T") or ""))) is not None]
    if not evs:
        return []
    shift = datetime.now(UTC) - max(x[2] for x in evs)
    built = [r for n, e, ts in evs if (r := replay.to_alert(e, dataset=name, src=path.name, line=n, ts=ts + shift, original=ts.isoformat()))]
    built.sort(key=lambda r: (-r[0]["rule"]["level"], r[0]["timestamp"]))
    return [r[0] for r in sorted(built[:PER_SET], key=lambda r: r[0]["timestamp"])]


def _host(event) -> str:
    return next((x.value for x in event.entities if x.kind == "host"), "-")


def _rename(obj, old: str, new: str):
    if isinstance(obj, str):
        return obj.replace(old, new)
    if isinstance(obj, list):
        return [_rename(x, old, new) for x in obj]
    if isinstance(obj, dict):
        return {k: _rename(v, old, new) for k, v in obj.items()}
    return obj


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="")
    ap.add_argument("--stamp", default="x")
    ap.add_argument("--candidates", type=int, default=1, help="how many distinct real rules to offer; the spec picks the first the DEPLOYED API matches")
    args = ap.parse_args()

    import time

    import replay
    from real_inputs import sigma_rules

    from triagepilot.enrichment.sigma import validate_sigma
    from triagepilot.normalization import normalize
    from triagepilot_api.detection import rule_runtime, sigma_engine

    rules = []
    for path, text in sigma_rules(under="rules/windows"):
        doc = yaml.safe_load(text)
        if not isinstance(doc, dict) or str(doc.get("level", "")).lower() not in ("medium", "high", "critical") or str(doc.get("status", "")).lower() not in ("stable", "test"):
            continue
        try:
            if getattr(validate_sigma(doc), "errors", None):
                continue
            compiled = sigma_engine.compile_rule(doc)
            types = rule_runtime._event_types(doc)
        except Exception:  # noqa: BLE001 - the product cannot import it: not a candidate
            continue
        if types:
            rules.append((path, text, doc, compiled, types))

    highs: list = []
    mediums: list = []
    seen_rules: set = set()
    t0 = time.monotonic()
    done = False
    for pool in POOLS:
        files = pool_files(pool)
        assert_no_test_capture(files)  # lane AI's guard, and ours: by name, whatever the pool says
        refuse_test_captures(n for n, _ in files)
        for name, path in files:
            if done or time.monotonic() - t0 > BUDGET_S:
                done = True
                break
            docs = set_alerts(name, path, replay)
            events = []
            for i, d in enumerate(docs):
                res = normalize("wazuh", d, tenant_id="tnt_pair", raw_event_id=f"raw_{i}", event_id=f"evt_{i}")
                if res.event is not None:
                    events.append((d, res.event))
            by_type: dict[str, list] = {}
            for d, e in events:
                by_type.setdefault(e.event_type, []).append((d, e))
            for path_, text, doc, compiled, types in rules:
                if str(path_) in seen_rules:
                    continue
                pool_ev = [x for t in types for x in by_type.get(t, [])]
                hits = [(d, e) for d, e in pool_ev if compiled.predicate(e)]
                misses = [(d, e) for d, e in pool_ev if not compiled.predicate(e)]
                by_host: dict[str, list] = {}
                for d, e in hits:
                    by_host.setdefault(_host(e), []).append((d, e))
                multi = [v for v in by_host.values() if len(v) >= 2]
                if multi and misses:
                    seen_rules.add(str(path_))
                    cand = (path_, text, doc, compiled, f"{pool}:{name}", multi[0][:2], misses[0])
                    (highs if str(doc.get("level", "")).lower() in ("high", "critical") else mediums).append(cand)
                    if len(highs) >= args.candidates:
                        done = True
                        break
        if done:
            break
    ordered = (highs + mediums)[: args.candidates]
    if not ordered:
        print(json.dumps({"error": "no real SigmaHQ rule matches a real event twice on one host in the DEV captures scanned"}))
        return 2

    built = []
    for k, (path, text, doc, compiled, capture, hits, miss) in enumerate(ordered):
        old_host = _host(hits[0][1])
        out_hits = [d for d, _ in hits]
        out_miss = miss[0]
        if args.host and old_host != "-":
            out_hits = [_rename(d, old_host, args.host) for d in out_hits]
            out_miss = _rename(out_miss, old_host, args.host)
        for i, d in enumerate(out_hits + [out_miss]):  # unique ids: the stack drops an alert id it has already stored
            d["id"] = f"{d.get('id', 'e2e')}.{args.stamp}-{k}-{i}"
        # the renamed alerts are what the spec ingests: they must still behave as the real ones did (by THIS working tree's engine; the spec then asks the DEPLOYED API)
        ok = True
        for i, d in enumerate(out_hits):
            res = normalize("wazuh", d, tenant_id="tnt_pair", raw_event_id=f"raw_h{i}", event_id=f"evt_h{i}")
            if res.event is None or not compiled.predicate(res.event):
                ok = False
        res = normalize("wazuh", out_miss, tenant_id="tnt_pair", raw_event_id="raw_m", event_id="evt_m")
        if res.event is None or compiled.predicate(res.event):
            ok = False
        if not ok:
            continue
        built.append({"rule_yaml": text, "hits": out_hits, "miss": out_miss, "capture": capture, "sigma_path": str(path.relative_to(ROOT)) if path.is_absolute() else str(path),
                      "level": str(doc.get("level")), "title": str(doc.get("title"))})
    if not built:
        print(json.dumps({"error": "a renamed alert no longer behaves as the real one did, for every candidate"}))
        return 3
    # the first candidate keeps the old top-level shape; the others follow as alternatives. The DEPLOYED API, not this working tree, decides which one the spec uses.
    print(json.dumps({**built[0], "alternatives": built[1:]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
