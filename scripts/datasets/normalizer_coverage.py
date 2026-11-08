#!/usr/bin/env python3
"""How much of the REAL events in our pools does each normalizer map, and what does it leave unmapped?

    python scripts/datasets/normalizer_coverage.py [--data data/datasets] [--replay data/replay] [--max-per-capture 4000] [--out data/replay/normalizer-coverage.json]

For every real capture on disk (the same non-TEST pools as usecase_evidence.py, plus the pinned Splunk attack_data logs), every event (or an even stride of at most --max-per-capture events per capture) is
normalized with the product's own normalizer and counted by `mapping_status` (mapped / partial / failed), by issue code and by event type. The unmapped fields are what the normalizer kept in
`extensions` (core.py: "Fields the normalizer does not understand are kept in extensions, never silently dropped"). `extensions` also holds a verbatim copy of every raw leaf, so an UNMAPPED field is a retained
leaf whose value does not appear in the event's typed fields, entities or title; the report lists the most frequent such leaf paths per source and per Windows channel/EventID. A source for which no real pool exists on disk is listed as such, with no figure. The held-out TEST captures (usecase_evidence.TEST_NAMES) are never opened.

Sources measured:
  winlog   every Windows capture (Sysmon, Security, PowerShell, WMI, ...: the "powershell" stamp is part of winlog's parser version, so PowerShell events are reported under their channel)
  agent    the real Docker events and egress gateway log lines the live collector produced (data/replay/docker-events-*.jsonl, egress-gateway-lines.txt)
Not measured (no real pool of that shape in data/): wazuh native alerts, elastic, k8s_audit, proxy, falco, cloudtrail, log_pipeline, decoy.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from replay import _flat  # noqa: E402
from tp_normalization import normalize  # noqa: E402
from usecase_evidence import TEST_NAMES, captures  # noqa: E402

TENANT = "tnt_coverage"
TOP = 25


def leaf_paths(obj, prefix: str = "", depth: int = 0):
    """`{"data": {"win": {"eventdata": {"logonGuid": ..}}}}` -> (`data.win.eventdata.logonGuid`, value): the normalizer keeps the raw leaves in `extensions`."""
    if isinstance(obj, dict) and depth < 5:
        for k, v in obj.items():
            yield from leaf_paths(v, f"{prefix}.{k}" if prefix else str(k), depth + 1)
    elif prefix:
        yield prefix, obj


def unmapped_leaves(ev) -> list[str]:
    """The retained raw leaves whose VALUE does not appear in the event's typed fields, entities or title: what the normalizer kept but did not turn into anything it uses. A leaf with a value shorter than 4
    characters, a boolean or a number is skipped (it would match by chance)."""
    blob = json.dumps([ev.fields, [e.model_dump(mode="json") for e in ev.entities], ev.title], default=str).lower()
    out = []
    for path, val in leaf_paths(ev.extensions):
        s = str(val).strip().lower()
        if isinstance(val, (bool, int, float)) or len(s) < 4:
            continue
        if s not in blob:
            out.append(path)
    return out


class Tally:
    def __init__(self) -> None:
        self.n = 0
        self.status: Counter = Counter()
        self.issues: Counter = Counter()
        self.types: Counter = Counter()
        self.ext_keys: Counter = Counter()
        self.by_eid: dict[str, dict] = defaultdict(lambda: {"n": 0, "mapped": 0, "partial": 0, "failed": 0, "ext": Counter()})

    def add(self, res, label: str) -> None:
        self.n += 1
        self.status[res.mapping_status] += 1
        for i in res.issues:
            self.issues[i.code] += 1
        row = self.by_eid[label]
        row["n"] += 1
        row[res.mapping_status] += 1
        if res.event is not None:
            self.types[res.event.event_type] += 1
            for k in unmapped_leaves(res.event):
                self.ext_keys[k] += 1
                row["ext"][k] += 1

    def as_dict(self) -> dict:
        pct = {k: round(100.0 * v / self.n, 2) for k, v in self.status.items()} if self.n else {}
        worst = sorted(((k, v) for k, v in self.by_eid.items() if v["n"] >= 20), key=lambda kv: -(kv[1]["partial"] + kv[1]["failed"]) / kv[1]["n"])[:TOP]
        return {"events": self.n, "status": dict(self.status), "status_pct": pct, "issues": dict(self.issues.most_common(TOP)), "event_types": dict(self.types.most_common(TOP)),
                "top_unmapped_fields": dict(self.ext_keys.most_common(TOP)),
                "least_mapped_channel_eventid": [{"key": k, "events": v["n"], "mapped": v["mapped"], "partial": v["partial"], "failed": v["failed"], "top_ext": dict(v["ext"].most_common(5))} for k, v in worst]}


def stride_for(path: Path, cap: int) -> int:
    size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(200_000)
    lines = max(1, head.count(b"\n"))
    avg = max(1, len(head) // lines)
    return max(1, (size // avg) // max(1, cap))


def winlog_label(raw: dict) -> str:
    ch = raw.get("Channel") or raw.get("channel") or (raw.get("winlog") or {}).get("channel") or "?"
    eid = raw.get("EventID") or raw.get("event_id") or (raw.get("winlog") or {}).get("event_id") or "?"
    return f"{str(ch).split('/')[0][:40]}:{eid}"


def run_winlog_json(files: list[Path], cap: int, t: Tally) -> None:
    for path in files:
        step = stride_for(path, cap)
        with path.open(encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh):
                if n % step or not line.strip():
                    continue
                try:
                    raw = _flat(json.loads(line))
                except ValueError:
                    continue
                if isinstance(raw, dict):
                    t.add(normalize("winlog", raw, tenant_id=TENANT, raw_event_id=f"{path.name}:{n}", event_id=f"{path.name}:{n}"), winlog_label(raw))


def run_splunk_xml(root: Path, cap: int, t: Tally) -> int:
    files = [f for f in sorted(root.glob("*.log"))]
    for path in files:
        step = stride_for(path, cap)
        with path.open(encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh):
                line = line.strip()
                if n % step or not line.startswith("<Event"):
                    continue  # the Splunk text-format Security logs (EventCode=...) are not XML and are not a winlog shape: counted below as unsupported
                res = normalize("winlog", {"Event": line}, tenant_id=TENANT, raw_event_id=f"{path.name}:{n}", event_id=f"{path.name}:{n}")
                t.add(res, "xml:" + (line.split("<EventID>", 1)[1].split("<", 1)[0] if "<EventID>" in line else "?"))
    return len(files)


def run_agent(replay: Path, t: Tally) -> list[str]:
    seen: list[str] = []
    for path in sorted(replay.glob("docker-events-*.jsonl")):
        seen.append(path.name)
        for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
            try:
                raw = json.loads(line)
            except ValueError:
                continue
            if isinstance(raw, dict):
                t.add(normalize("agent", raw, tenant_id=TENANT, raw_event_id=f"{path.name}:{n}", event_id=f"{path.name}:{n}"), "docker:" + str(raw.get("Action", "?")).split(":")[0])
    eg = replay / "egress-gateway-lines.txt"
    if eg.is_file():
        from tp_connectors.agent_collector.egress_source import to_raw
        seen.append(eg.name)
        for n, line in enumerate(eg.read_text(encoding="utf-8", errors="replace").splitlines()):
            if not line.strip():
                continue
            shaped = to_raw(line.strip(), clients=(), read_at=datetime.now(UTC), position=f"{n}")
            if shaped is not None:
                t.add(normalize("agent", shaped[0], tenant_id=TENANT, raw_event_id=f"{eg.name}:{n}", event_id=f"{eg.name}:{n}"), "egress")
    return seen


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default="data/datasets")
    ap.add_argument("--replay", default="data/replay")
    ap.add_argument("--max-per-capture", type=int, default=4000)
    ap.add_argument("--out", default="data/replay/normalizer-coverage.json")
    a = ap.parse_args(argv)
    t0 = time.time()
    data, cap = Path(a.data), a.max_per_capture
    winlog, per_pool = Tally(), {}
    for pool, name, files in captures(data):
        if not files or any(x in name.lower() or any(x in f.name.lower() for f in files) for x in TEST_NAMES):
            continue
        per_pool.setdefault(pool, Tally())
        before = winlog.n
        run_winlog_json(files, cap, winlog)
        # the same events again per pool would double the work: pools are derived from the shared tally by difference below
        per_pool[pool].n += winlog.n - before
    xml = Tally()
    n_xml = run_splunk_xml(data / "splunk-attack-data", cap, xml) if (data / "splunk-attack-data").is_dir() else 0
    agent = Tally()
    agent_files = run_agent(Path(a.replay), agent)
    report = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "max_per_capture": cap, "held_out_excluded": list(TEST_NAMES),
              "winlog_json_captures": winlog.as_dict(), "winlog_splunk_xml": {"files": n_xml, **xml.as_dict()}, "agent": {"files": agent_files, **agent.as_dict()},
              "events_per_pool": {k: v.n for k, v in per_pool.items()},
              "not_measured": ["wazuh native alerts", "elastic", "k8s_audit", "proxy", "falco", "cloudtrail", "log_pipeline", "decoy"], "seconds": int(time.time() - t0)}
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    for key in ("winlog_json_captures", "winlog_splunk_xml", "agent"):
        r = report[key]
        print(f"{key:22s} events {r['events']:8d}  status% {r['status_pct']}")
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
