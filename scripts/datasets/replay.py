#!/usr/bin/env python3
"""Replay real attack telemetry into the stack the way a SIEM would hold it, so TriagePilot's own Wazuh connector pulls it.

    # inside the stack's backend network (the indexer is not published); see Security/scan/stack.sh `replay`
    python replay.py --data /data/datasets --indexer http://wazuh-indexer:9200 [--per-set 400] [--no-retime] [--dry-run]

Input (fetched by scripts/datasets/datasets.py, unmodified upstream data):
  otrf-mordor/*/*.json   OTRF Security-Datasets (Mordor): Windows Security + Sysmon + PowerShell events, JSON lines
  evtx-attack-json/*.jsonl  sbousseaden/EVTX-ATTACK-SAMPLES converted from .evtx by `datasets.py evtx-to-json` (optional)

What it does, and what it does NOT do:
  * each event becomes ONE Wazuh-format alert document (`rule`, `agent`, `data.win.system`, `data.win.eventdata` with Wazuh's camelCase
    field names), written to `wazuh-alerts-4.x-<date>` in the Wazuh indexer. TriagePilot's Wazuh connector (type `wazuh`) then reads it exactly
    as it reads a real manager's alerts. The event content is the real dataset's; nothing is invented.
  * Wazuh's own ruleset did not decode these events (the manager never saw them), so `rule.*` is assigned HERE from the Windows event id
    (id `tp-replay-<eventid>`, group `replay`), and every document carries `replay: {dataset, original_timestamp, source_file}`. This is
    stated in the documents so nobody mistakes it for a manager-raised detection. The detections come from TriagePilot's own Sigma engine.
  * `--retime` (default) shifts each dataset so its LAST event is `now`: the connector's look-back window and "no future documents" rule
    treat it as live. The original timestamp is kept in `replay.original_timestamp`.
  * idempotent: document ids are a hash of (dataset file, line), so a second run overwrites the same documents.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

# Windows event id -> (what it is, wazuh rule level). Only events a SOC rule would look at; the rest are skipped.
INTERESTING: dict[tuple[str, int], tuple[str, int]] = {
    ("Microsoft-Windows-Sysmon/Operational", 1): ("Process creation", 5),
    ("Microsoft-Windows-Sysmon/Operational", 3): ("Network connection", 4),
    ("Microsoft-Windows-Sysmon/Operational", 7): ("Image loaded", 3),
    ("Microsoft-Windows-Sysmon/Operational", 8): ("CreateRemoteThread", 8),
    ("Microsoft-Windows-Sysmon/Operational", 10): ("Process access", 7),
    ("Microsoft-Windows-Sysmon/Operational", 11): ("File created", 4),
    ("Microsoft-Windows-Sysmon/Operational", 12): ("Registry object create/delete", 4),
    ("Microsoft-Windows-Sysmon/Operational", 13): ("Registry value set", 5),
    ("Microsoft-Windows-Sysmon/Operational", 17): ("Pipe created", 5),
    ("Microsoft-Windows-Sysmon/Operational", 22): ("DNS query", 4),
    ("Security", 4624): ("Logon success", 3), ("Security", 4625): ("Logon failure", 5), ("Security", 4648): ("Explicit-credential logon", 6),
    ("Security", 4662): ("Directory service object operation", 6), ("Security", 4672): ("Special privileges assigned", 4),
    ("Security", 4688): ("Process creation (Security)", 4), ("Security", 4697): ("Service installed", 8), ("Security", 4698): ("Scheduled task created", 7),
    ("Security", 4720): ("Account created", 8), ("Security", 4768): ("Kerberos TGT requested", 4), ("Security", 4769): ("Kerberos service ticket", 4),
    ("Security", 5140): ("Network share accessed", 5), ("Security", 1102): ("Audit log cleared", 12),
    ("Microsoft-Windows-PowerShell/Operational", 4104): ("PowerShell script block", 6),
    ("Windows PowerShell", 800): ("PowerShell pipeline execution", 4),
    ("System", 7045): ("Service installed", 8),
}


def camel(k: str) -> str:
    return k[:1].lower() + k[1:] if k else k


def parse_ts(s: str) -> datetime | None:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(UTC)
    except (ValueError, AttributeError):
        return None


def read_events(path: Path):
    with path.open(encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                yield n, d


def to_alert(ev: dict, *, dataset: str, src: str, line: int, ts: datetime, original: str) -> dict | None:
    chan = ev.get("Channel") or ev.get("channel") or ""
    try:
        eid = int(ev.get("EventID"))
    except (TypeError, ValueError):
        return None
    meta = INTERESTING.get((chan, eid))
    if meta is None:
        return None
    what, level = meta
    host = ev.get("Hostname") or ev.get("Computer") or "unknown-host"
    system = {"eventID": str(eid), "channel": chan, "computer": host, "providerName": ev.get("SourceName") or ev.get("ProviderName") or "",
              "systemTime": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"}
    skip = {"Message", "EventID", "SourceName", "TimeCreated", "Hostname", "Task", "Level", "Keywords", "Channel", "ProviderGuid", "@timestamp", "EventTime",
            "Opcode", "RecordNumber", "ThreadID", "ProcessID", "Version", "EventType", "SeverityValue", "Severity", "Domain", "AccountName", "AccountType",
            "UserID", "ExecutionProcessID", "ExecutionThreadID", "EventReceivedTime", "SourceModuleName", "SourceModuleType", "port", "tags", "type", "@version"}
    eventdata = {camel(k): (v if isinstance(v, (str, int, float, bool)) else json.dumps(v)) for k, v in ev.items() if k not in skip and v not in (None, "")}
    doc_id = hashlib.sha256(f"{src}:{line}".encode()).hexdigest()[:32]
    return {
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
        "@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",  # added by the manager's Filebeat on every real wazuh-alerts document; the connector pages on it
        "id": doc_id,
        "agent": {"id": "000", "name": host},
        "manager": {"name": "tp-replay"},
        "rule": {"id": f"tp-replay-{eid}", "level": level, "description": f"{what} (Windows {chan} {eid}) from {dataset}", "groups": ["windows", "replay", dataset],
                 "firedtimes": 1, "mail": False},
        "decoder": {"name": "windows_eventchannel"},
        "location": "EventChannel",
        "data": {"win": {"system": system, "eventdata": eventdata}},
        "full_log": (ev.get("Message") or "")[:2000],
        "replay": {"dataset": dataset, "original_timestamp": original, "source_file": src},
    }, doc_id


def datasets(root: Path):
    for p in sorted((root / "otrf-mordor").glob("*/*.json")):
        yield "mordor:" + p.parent.name.replace("datasets_atomic_windows_", ""), p
    for p in sorted((root / "evtx-attack-json").glob("*.jsonl")):
        yield "evtx:" + p.stem, p


def bulk(indexer: str, docs: list[tuple[str, str, dict]]) -> int:
    body = "".join(json.dumps({"index": {"_index": idx, "_id": did}}) + "\n" + json.dumps(d) + "\n" for idx, did, d in docs).encode()
    req = urllib.request.Request(indexer.rstrip("/") + "/_bulk", data=body, headers={"Content-Type": "application/x-ndjson"}, method="POST")
    with urllib.request.urlopen(req, timeout=120) as r:
        out = json.loads(r.read())
    if out.get("errors"):
        bad = [i for i in out["items"] if next(iter(i.values())).get("error")]
        raise RuntimeError(f"{len(bad)} bulk errors, first: {next(iter(bad[0].values()))['error']}")
    return len(docs)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="data/datasets")
    ap.add_argument("--indexer", default="http://wazuh-indexer:9200")
    ap.add_argument("--per-set", type=int, default=400, help="max alerts per dataset file (the highest-level ones first, then chronological)")
    ap.add_argument("--no-retime", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    root, now, total = Path(a.data), datetime.now(UTC), 0
    sets = list(datasets(root))
    if not sets:
        print(f"no datasets under {root}: run scripts/datasets/datasets.py fetch first", file=sys.stderr)
        return 2
    summary, skipped = {}, []
    for d in sorted((root / "otrf-mordor").glob("*/")) if (root / "otrf-mordor").is_dir() else []:
        if d.is_dir() and not any(d.glob("*.json")):  # the archive was extracted but the data file is gone (endpoint protection removed it)
            print(f"{'mordor:' + d.name.replace('datasets_atomic_windows_', ''):70} SKIPPED, no .json telemetry in the extracted directory (a pcap-only set, or the file was removed after extraction)", file=sys.stderr)
            skipped.append(d.name)
    for name, path in sets:
        try:
            evs = [(n, e, parse_ts(e.get("@timestamp") or e.get("TimeCreated") or e.get("EventTime", "").replace(" ", "T"))) for n, e in read_events(path)]
        except OSError as e:  # e.g. endpoint protection on the machine that holds the data blocks a file full of attack tooling strings: say so, do not hide it
            print(f"{name:70} SKIPPED, unreadable: {e}", file=sys.stderr)
            skipped.append(name)
            continue
        evs = [x for x in evs if x[2] is not None]
        if not evs:
            print(f"{name:70} SKIPPED, no parseable events in {path.name} ({path.stat().st_size} bytes)", file=sys.stderr)
            skipped.append(name)
            continue
        last = max(x[2] for x in evs)
        shift = timedelta(0) if a.no_retime else (now - timedelta(seconds=30)) - last
        built = []
        for n, e, ts in evs:
            r = to_alert(e, dataset=name, src=path.name, line=n, ts=ts + shift, original=ts.isoformat())
            if r:
                built.append(r)
        built.sort(key=lambda r: (-r[0]["rule"]["level"], r[0]["timestamp"]))
        keep = sorted(built[: a.per_set], key=lambda r: r[0]["timestamp"])
        docs = [(f"wazuh-alerts-4.x-{r[0]['timestamp'][:10].replace('-', '.')}", r[1], r[0]) for r in keep]
        summary[name] = {"events_in_file": len(evs), "alerts_built": len(built), "indexed": 0 if a.dry_run else len(docs)}
        if not a.dry_run:
            for i in range(0, len(docs), 500):
                total += bulk(a.indexer, docs[i:i + 500])
        print(f"{name:70} file {len(evs):6}  alerts {len(built):6}  -> {len(docs)}")
    if not a.dry_run:
        urllib.request.urlopen(urllib.request.Request(a.indexer.rstrip("/") + "/wazuh-alerts-*/_refresh", method="POST"), timeout=60).read()
    print(json.dumps({"indexed_total": total, "datasets": len(summary), "skipped_unreadable": skipped, "indexer": a.indexer, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
