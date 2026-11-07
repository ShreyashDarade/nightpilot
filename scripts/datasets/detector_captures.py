#!/usr/bin/env python3
"""Which REAL non-TEST captures make which registered detector fire (the list a live post-deploy proof should replay), with the capture lines that raised each finding.

    python scripts/datasets/detector_captures.py [--data data/datasets] [--out data/replay/detector-captures.json] [--only SUBSTR ...]

Every event of every capture is read from the capture file, normalized with the product's winlog normalizer, ordered by event time and fed to EVERY detector of `tp_detectors.registry` with its
default configuration and a fresh in-memory state per capture. No agent policy is configured (the ai_agent detectors judge only registered agents, so they stay silent here by design). The
held-out TEST captures are never opened (same exclusion as usecase_evidence.py). A finding's evidence ids are `<capture file>:<0-based line>`. Detectors fire on what they were built for, so a
quiet detector on a capture proves nothing about the product; this report answers only "if I replay capture X into a tenant with the detectors on, what comes out".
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
from tp_detectors.base import InMemoryStateBackend, run_detectors  # noqa: E402
from tp_detectors.registry import all_detectors  # noqa: E402
from tp_normalization import normalize  # noqa: E402
from usecase_evidence import TEST_NAMES, captures  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="data/datasets")
    ap.add_argument("--out", default="data/replay/detector-captures.json")
    ap.add_argument("--only", nargs="+", help="only captures whose name contains one of these")
    a = ap.parse_args(argv)
    dets = all_detectors()
    wanted = None if any(d.event_types is None for d in dets) else set().union(*[set(d.event_types or ()) for d in dets])
    report: dict = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "detectors": {d.id: d.version for d in dets}, "captures": {}, "by_detector": defaultdict(list)}
    t0 = time.time()
    for pool, name, files in captures(Path(a.data)):
        if not files or any(t in name.lower() or any(t in f.name.lower() for f in files) for t in TEST_NAMES):
            continue
        if a.only and not any(o in name for o in a.only):
            continue
        events = []
        for path in files:
            with path.open(encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw = _flat(json.loads(line))
                    except ValueError:
                        continue
                    if not isinstance(raw, dict):
                        continue
                    res = normalize("winlog", raw, tenant_id="tnt_proof", raw_event_id=f"{path.name}:{n}", event_id=f"{path.name}:{n}")
                    if res.event is not None and (wanted is None or res.event.event_type in wanted):
                        events.append(res.event)
        events.sort(key=lambda e: (e.event_time, e.id))
        backend = InMemoryStateBackend()
        per: Counter = Counter()
        sev: dict[str, Counter] = defaultdict(Counter)
        lines: dict[str, list[str]] = defaultdict(list)
        for e in events:
            for f in run_detectors(dets, e, backend):
                per[f.detector_id] += 1
                sev[f.detector_id][f.severity] += 1
                if len(lines[f.detector_id]) < 3:
                    lines[f.detector_id].append(f.evidence_event_ids[-1])
        key = f"{pool}:{name}"
        if per:
            report["captures"][key] = {"events_considered": len(events), "findings": {d: {"n": n, "severities": dict(sev[d]), "first_lines": lines[d]} for d, n in sorted(per.items())}}
            for d in per:
                report["by_detector"][d].append({"capture": key, "findings": per[d], "severities": dict(sev[d]), "first_lines": lines[d]})
    report["by_detector"] = {d: sorted(v, key=lambda x: -x["findings"]) for d, v in sorted(report["by_detector"].items())}
    report["seconds"] = int(time.time() - t0)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps({"out": str(out), "captures_with_findings": len(report["captures"]), "captures_per_detector": {d: len(v) for d, v in report["by_detector"].items()}, "seconds": report["seconds"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
