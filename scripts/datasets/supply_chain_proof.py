#!/usr/bin/env python3
"""Run the supply-chain process-lineage detector over the REAL non-TEST captures, through the product's own winlog normalizer, and report every finding with the capture line it came from.

    python scripts/datasets/supply_chain_proof.py [--data data/datasets] [--out data/replay/supply-chain-lineage-proof.json]

Nothing is generated: each process-creation (Sysmon 1, Security 4688) and network (Sysmon 3) event of every capture is read from the capture file, normalized with
`tp_normalization` (source `winlog`), ordered by event time and fed to `tp_detectors.supply_chain.process_lineage.ProcessLineage` with an in-memory state, one fresh state per capture.
`event.id` of each normalized event is `<capture file>:<0-based line>`, so a finding's evidence names the exact lines. The held-out TEST captures of the detection measurement are never opened
(same exclusion as usecase_evidence.py). The report also counts the OPPORTUNITIES (process starts whose parent or image is a developer tool, and network events of a developer tool) so a quiet
result can be read for what it is: no finding on a capture that has no developer-tool activity proves nothing about it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from replay import _flat  # noqa: E402
from tp_detectors.base import InMemoryStateBackend, basename, run_detectors  # noqa: E402
from tp_detectors.supply_chain.process_lineage import ProcessLineage  # noqa: E402
from tp_normalization import normalize  # noqa: E402
from usecase_evidence import captures  # noqa: E402 - the same pool listing and TEST exclusion

_WANTED = re.compile(r'"(?:EventID|event_id)"\s*:\s*(?:1|3|4688)\b')
TEST_NAMES = ("lsass", "msf_record_mic", "wuauclt", "proxylogon", "apt29_day1", "apt29_day2")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="data/datasets")
    ap.add_argument("--out", default="data/replay/supply-chain-lineage-proof.json")
    a = ap.parse_args(argv)
    det = ProcessLineage()
    dev = {t.lower() for t in det.default_config["dev_tools"]}
    report: dict = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "detector": f"{det.id}@{det.version}", "captures": {}, "findings": []}
    totals: Counter = Counter()
    t0 = time.time()
    for pool, name, files in captures(Path(a.data)):
        if not files or any(t in name.lower() or any(t in f.name.lower() for f in files) for t in TEST_NAMES):
            continue
        events = []
        for path in files:
            with path.open(encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh):
                    line = line.strip()
                    if not line or not _WANTED.search(line):  # cheap raw filter: Sysmon 1 / 3 and Security 4688, whatever the spacing of the JSON
                        continue
                    try:
                        raw = _flat(json.loads(line))
                    except ValueError:
                        continue
                    if not isinstance(raw, dict):
                        continue
                    res = normalize("winlog", raw, tenant_id="tnt_proof", raw_event_id=f"{path.name}:{n}", event_id=f"{path.name}:{n}")
                    if res.event is not None and res.event.event_type in ("process_start", "network_conn"):
                        events.append(res.event)
        events.sort(key=lambda e: (e.event_time, e.id))
        backend = InMemoryStateBackend()
        opportunities = sum(1 for e in events if (basename(e.fields.get("parent_process")) in dev or basename(e.fields.get("process_name")) in dev))
        found = []
        for e in events:
            for f in run_detectors([det], e, backend):
                found.append({"severity": f.severity, "title": f.title, "host": f.entity.value, "evidence_lines": f.evidence_event_ids, "key": f.fingerprint_key,
                              "attack_ids": f.attack_ids, "command_line": f.details.get("command_line"), "chain": f.details.get("chain")})
        key = f"{pool}:{name}"
        report["captures"][key] = {"process_and_network_events": len(events), "developer_tool_opportunities": opportunities, "findings": len(found)}
        for f in found:
            report["findings"].append({"capture": key, **f})
            totals[f["severity"]] += 1
        totals["captures"] += 1
        totals["events"] += len(events)
        totals["opportunities"] += opportunities
    report["totals"] = dict(totals)
    report["seconds"] = int(time.time() - t0)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps({"out": str(out), "totals": report["totals"], "seconds": report["seconds"],
                      "captures_with_findings": sorted({f["capture"] for f in report["findings"]})}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
