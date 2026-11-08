#!/usr/bin/env python3
"""Look for REAL credential-then-lateral and privilege-escalation chains in the pinned open datasets, and count the single stages.

    python scripts/datasets/intrusion_chain_search.py [--data data/datasets] [--out data/replay/intrusion-chain-search.json] [--limit N]

Sources (all pinned in scripts/datasets/sources.lock.json, none a held-out TEST capture):
  otrf-mordor-extra/extracted/*.json    the 8 OTRF recordings the earlier pull skipped (7 atomic sets + CALDERA ATT&CK-evals round 1 day 1), one JSON event per line
  splunk-attack-data/*.log              the 76 pinned Splunk attack_data Windows logs (Sysmon / Security XML), grouped by technique__scenario
Every event is normalized with the product's winlog normalizer and fed, in event-time order, to the three intrusion detectors with a fresh state per capture. Alongside, per capture and host:
  * the single escalation STAGES seen (the detector's own `stage_of_process` and UAC registry rule), so "no chain" can be read against "how many single stages were there";
  * the credential-theft commands (`credential_kind`) and the lateral-movement commands (`lateral_target`), with their first event times, so "credential then lateral" can be checked by hand.
The report lists findings with the evidence line of every event (`<file>:<0-based line>`), for a person to judge true or false. Nothing here proves a detector: it lists what exists.
--limit N reads only the first N lines of each file (a smoke test).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from replay import _flat  # noqa: E402
from tp_detectors import REGISTRY, InMemoryStateBackend, run_detectors  # noqa: E402
from tp_detectors.base import field_of, norm_path  # noqa: E402
from tp_detectors.common import host_key, norm_cmd  # noqa: E402
from tp_detectors.intrusion.credential_then_lateral import credential_kind, lateral_target  # noqa: E402
from tp_detectors.intrusion.privilege_escalation_chain import UAC_REGISTRY, stage_of_process  # noqa: E402
from tp_normalization import normalize  # noqa: E402

TENANT = "tnt_chain_search"


def detectors():
    ds = REGISTRY.values() if isinstance(REGISTRY, dict) else REGISTRY
    return [d for d in ds if getattr(d, "id", "").startswith("intrusion.")]


def events_of_json(path: Path, limit: int | None):
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh):
            if limit is not None and n >= limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                raw = _flat(json.loads(line))
            except ValueError:
                continue
            if isinstance(raw, dict):
                yield f"{path.name}:{n}", raw


def events_of_xml(path: Path, limit: int | None):
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh):
            if limit is not None and n >= limit:
                break
            line = line.strip()
            if line.startswith("<Event"):
                yield f"{path.name}:{n}", {"Event": line}


def analyse(name: str, source) -> dict:
    events = []
    for eid, raw in source:
        try:
            ev = normalize("winlog", raw, tenant_id=TENANT, raw_event_id=eid, event_id=eid).event
        except Exception:  # noqa: BLE001 - a hostile or odd record must not stop the search
            ev = None
        if ev is not None:
            events.append(ev)
    events.sort(key=lambda e: (e.event_time, e.id))
    dets, backend, findings = detectors(), InMemoryStateBackend(), []
    stages: dict[str, Counter] = defaultdict(Counter)
    first_stage: dict[str, dict] = defaultdict(dict)
    cred: dict[str, list] = defaultdict(list)
    lat: dict[str, list] = defaultdict(list)
    for ev in events:
        for f in run_detectors(dets, ev, backend):
            findings.append({"detector": f.detector_id, "severity": f.severity, "entity": f"{f.entity.kind}:{f.entity.value}", "title": f.title, "evidence": f.evidence_event_ids[:10], "details": f.details})
        host = host_key(ev)
        if host is None:
            continue
        if ev.event_type == "process_start":
            hit = stage_of_process(ev)
            if hit:
                stages[host][hit[0]] += 1
                first_stage[host].setdefault(hit[0], {"at": ev.event_time.isoformat(), "event": ev.id, "what": hit[1][:120]})
            norm = norm_cmd(ev)
            ck = credential_kind(norm)
            if ck:
                cred[host].append({"kind": ck, "at": ev.event_time.isoformat(), "event": ev.id})
            lt = lateral_target(norm)
            if lt:
                lat[host].append({"kind": lt[0], "target": lt[1], "at": ev.event_time.isoformat(), "event": ev.id})
        elif ev.event_type == "registry_set":
            path = norm_path(field_of(ev, "registry_path")).replace("\\registry\\user\\", "hku\\")
            if UAC_REGISTRY.search(path):
                stages[host]["uac_bypass"] += 1
                first_stage[host].setdefault("uac_bypass", {"at": ev.event_time.isoformat(), "event": ev.id, "what": "registry write " + path[-80:]})
    per_host = {h: {"stages": dict(c), "distinct_stages": len(c), "first": first_stage[h]} for h, c in stages.items()}
    return {"capture": name, "events": len(events), "findings": findings, "priv_esc_stages_by_host": per_host,
            "credential_commands": {h: v[:5] for h, v in cred.items()}, "lateral_commands": {h: v[:5] for h, v in lat.items()},
            "hosts_with_both_halves": sorted(set(cred) & set(lat)), "hosts_with_two_or_more_stages": sorted(h for h, c in stages.items() if len(c) >= 2)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="data/datasets")
    ap.add_argument("--out", default="data/replay/intrusion-chain-search.json")
    ap.add_argument("--limit", type=int)
    a = ap.parse_args(argv)
    data, t0, report = Path(a.data), time.time(), []
    extra = data / "otrf-mordor-extra" / "extracted"
    for f in sorted(extra.glob("*.json")) if extra.is_dir() else []:
        report.append(analyse("otrf-extra:" + f.name.split("__")[0], events_of_json(f, a.limit)))
        print(f"{report[-1]['capture'][:60]:60s} events {report[-1]['events']:8d} findings {len(report[-1]['findings'])}", flush=True)
    sp = data / "splunk-attack-data"
    groups: dict[str, list[Path]] = defaultdict(list)
    for f in sorted(sp.glob("*.log")) if sp.is_dir() else []:
        groups["__".join(f.name.split("__")[:2])].append(f)

    def chain(files):
        for f in files:
            yield from events_of_xml(f, a.limit)

    for scen, files in sorted(groups.items()):
        report.append(analyse("splunk:" + scen, chain(files)))
        print(f"{report[-1]['capture'][:60]:60s} events {report[-1]['events']:8d} findings {len(report[-1]['findings'])}", flush=True)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": int(time.time() - t0), "captures": report}, indent=1, default=str), encoding="utf-8")
    two = [(c["capture"], c["hosts_with_two_or_more_stages"]) for c in report if c["hosts_with_two_or_more_stages"]]
    both = [(c["capture"], c["hosts_with_both_halves"]) for c in report if c["hosts_with_both_halves"]]
    print("\nfindings:", {c["capture"]: [f["detector"] for f in c["findings"]] for c in report if c["findings"]})
    print("captures with two or more different escalation stages on one host (any time):", two)
    print("captures with a credential command AND a lateral command on one host (any order):", both)
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
