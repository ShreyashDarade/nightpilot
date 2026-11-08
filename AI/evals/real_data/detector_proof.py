"""Run the threat detectors (Backend/detectors, triagepilot.detectors) over REAL captures and record every finding with its evidence.

    python -m evals.real_data.detector_proof [--pools dev_atomics,dev_apt3,atomics_wider,evtx_all] [--only <capture substring>] [--out AI/evals/reports/detectors_real_data.json]

Data: the pools of evals.real_data.rule_fixtures (DEV atomics, DEV APT3, the 110 other OTRF Mordor atomic sets, all 278 EVTX-ATTACK-SAMPLES files). A TEST capture can never be in a pool
(``assert_no_test_capture``). Each raw event is normalized by the product's own ``winlog`` normalizer; the events of one capture are sorted by event time (stable; the order a time-ordered feed
delivers) and fed to every detector with a fresh state store per capture, so one capture can never influence another. Nothing is generated, sampled or edited.

What the report contains, per capture: events read / normalized / by event type, and each finding (detector, severity, entity, title, threshold, evidence event ids "<capture>:<file>:<0-based line>",
first/last seen). Per detector: captures where it fired and finding counts. The report does NOT say which findings are true or false: that judgement is made by reading the evidence against the capture's
own documentation (docs/audit/detectors_proof.txt records each judgement with its reasoning). There is no purely benign Windows telemetry on disk: the "noisy" evidence is the host background inside the
attack captures, where every finding is adjudicated individually.

Duplicates: some public sets publish the same recording twice (two OTRF folders, two EVTX file names). A capture whose files are byte-for-byte identical (SHA-256, in order) to one already
run is NOT run again: it is skipped and recorded under ``distinct.duplicates_skipped`` (capture, pool, the capture it repeats, the digest, the bytes), so a duplicate can never count twice in n, in
the event totals or in a detector's captures_fired. The first copy in pool order, then name order, is the one kept. ``--keep-duplicates`` restores the old behaviour (every file counted).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts" / "datasets"))

from evals.real_data import rule_fixtures as F  # noqa: E402
from triagepilot.detectors import REGISTRY, InMemoryStateBackend, run_detectors  # noqa: E402
from triagepilot.normalization import normalize  # noqa: E402

REPORT = Path(__file__).resolve().parents[1] / "reports" / "detectors_real_data.json"
SCHEMA = "detectors-real-data-1"
TENANT = "tnt_detector_proof"
DEFAULT_POOLS = ("dev_atomics", "dev_apt3", "atomics_wider", "evtx_all")
OWN_CATEGORIES = ("intrusion", "implant", "ai_agent")  # supply_chain detectors are lane DATA's and have their own proof


def captures(pool: str) -> dict[str, list[Path]]:
    out: dict[str, list[Path]] = defaultdict(list)
    files = F.pool_files(pool)
    F.assert_no_test_capture(files)
    for name, path in files:
        out[name].append(path)
    return dict(out)


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 22), b""):
            h.update(block)
    return h.hexdigest()


def capture_digest(paths: list[Path]) -> str:
    """One digest per capture: the SHA-256 of its files' SHA-256s in the capture's file order (a one-file capture still gets its own digest, so equal content means equal digest)."""
    return hashlib.sha256("\n".join(file_sha256(p) for p in paths).encode()).hexdigest()


def split_duplicates(ordered: list[tuple[str, str, list[Path]]]) -> tuple[list[tuple[str, str, list[Path]]], list[dict[str, Any]]]:
    """(pool, capture, files) in run order -> (the captures to run, the duplicates skipped with what each repeats). Pure apart from reading the files."""
    seen: dict[str, tuple[str, str]] = {}
    kept, skipped = [], []
    for pool, name, paths in ordered:
        d = capture_digest(paths)
        if d in seen:
            first = seen[d]
            skipped.append({"capture": name, "pool": pool, "repeats": {"capture": first[1], "pool": first[0]}, "sha256": d, "files": [p.name for p in paths], "bytes": sum(p.stat().st_size for p in paths)})
            continue
        seen[d] = (pool, name)
        kept.append((pool, name, paths))
    return kept, skipped


def capture_events(name: str, paths: list[Path]) -> tuple[list[Any], Counter[str], int]:
    events, raw_n = [], 0
    for path in paths:
        for n, _line, raw in F.numbered_lines(path):
            raw_n += 1
            eid = f"{name}:{path.name}:{n}"
            ev = normalize("winlog", raw, tenant_id=TENANT, raw_event_id=eid, event_id=eid).event
            if ev is not None:
                events.append(ev)
    events.sort(key=lambda e: e.event_time)  # stable: ties keep file/line order
    return events, Counter(e.event_type for e in events), raw_n


def run_capture(name: str, paths: list[Path], detectors: list[Any]) -> dict[str, Any]:
    events, types, raw_n = capture_events(name, paths)
    backend, found = InMemoryStateBackend(), []
    t0 = time.perf_counter()
    for ev in events:
        for f in run_detectors(detectors, ev, backend):
            found.append({"detector": f.detector_id, "severity": f.severity, "entity": f"{f.entity.kind}:{f.entity.value}", "title": f.title, "threshold": f.threshold.model_dump(),
                          "evidence": f.evidence_event_ids[:8], "evidence_count": len(f.evidence_event_ids), "first_seen": f.first_seen.isoformat(), "last_seen": f.last_seen.isoformat(),
                          "key": f.fingerprint_key, "attack_ids": f.attack_ids[:8], "explanation": f.explanation, "details": f.details})
    return {"capture": name, "files": [p.name for p in paths], "events_raw": raw_n, "events_normalized": len(events), "by_event_type": dict(types.most_common()),
            "span": [events[0].event_time.isoformat(), events[-1].event_time.isoformat()] if events else None, "findings": found, "seconds": round(time.perf_counter() - t0, 2)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pools", default=",".join(DEFAULT_POOLS))
    ap.add_argument("--only", default="", help="substring of the capture name")
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--keep-duplicates", action="store_true", help="count byte-identical captures again (the behaviour before the dedupe)")
    a = ap.parse_args(argv)
    detectors = [d for d in REGISTRY.values() if d.category in OWN_CATEGORIES]
    pools: dict[str, Any] = {}
    per_detector: dict[str, dict[str, Any]] = {d.id: {"captures_fired": [], "findings": 0, "by_severity": Counter()} for d in detectors}
    plan: list[tuple[str, str, list[Path]]] = []
    for pool in a.pools.split(","):
        plan += [(pool, n, p) for n, p in sorted(captures(pool).items()) if a.only in n]
    skipped: list[dict[str, Any]] = []
    if not a.keep_duplicates:
        plan, skipped = split_duplicates(plan)
        for s in skipped:
            print(f"[skip duplicate] {s['pool']} {s['capture']} repeats {s['repeats']['pool']} {s['repeats']['capture']} (sha256 {s['sha256'][:12]}, {s['bytes']} bytes)", flush=True)
    for pool in a.pools.split(","):
        caps = [(n, p) for pl, n, p in plan if pl == pool]
        rows = []
        for i, (name, paths) in enumerate(caps, 1):
            row = run_capture(name, paths, detectors)
            rows.append(row)
            for f in row["findings"]:
                s = per_detector[f["detector"]]
                s["findings"] += 1
                s["by_severity"][f["severity"]] += 1
                if name not in s["captures_fired"]:
                    s["captures_fired"].append(name)
            print(f"[{pool} {i}/{len(caps)}] {name}: {row['events_normalized']}/{row['events_raw']} events, {len(row['findings'])} findings, {row['seconds']}s", flush=True)
        pools[pool] = {"note": F.POOL_NOTES[pool], "captures": len(rows), "captures_skipped_duplicate": sum(1 for s in skipped if s["pool"] == pool),
                       "events_normalized": sum(r["events_normalized"] for r in rows), "events_raw": sum(r["events_raw"] for r in rows), "rows": rows}
    distinct = {"dedupe": "sha256 of the capture's files (in order); the first copy in pool and name order is kept" if not a.keep_duplicates else "off (--keep-duplicates)",
                "captures": sum(p["captures"] for p in pools.values()), "events_raw": sum(p["events_raw"] for p in pools.values()),
                "findings": sum(s["findings"] for s in per_detector.values()), "duplicates_skipped": skipped}
    out = {"schema": SCHEMA, "parser": "winlog", "detectors": {d.id: d.version for d in detectors},
           "per_detector": {k: {**v, "by_severity": dict(v["by_severity"]), "captures_fired_n": len(v["captures_fired"])} for k, v in per_detector.items()}, "distinct": distinct, "pools": pools}
    a.out.write_text(json.dumps(out, indent=1, ensure_ascii=False, default=str) + "\n", "utf-8")
    print(f"distinct: {distinct['captures']} captures, {distinct['events_raw']} events, {distinct['findings']} findings, {len(skipped)} duplicate(s) skipped")
    for did, s in out["per_detector"].items():
        print(f"{did:42s} findings {s['findings']:5d} on {s['captures_fired_n']:3d} captures {s['by_severity']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
