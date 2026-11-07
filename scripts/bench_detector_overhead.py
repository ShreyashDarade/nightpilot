"""Overhead of the threat detectors at ingest: events/s through the per-event detector step with and without the detectors, on the same REAL captured events.

    uv run python scripts/bench_detector_overhead.py [--events 20000] [--batch 250] [--out overhead.json]

WHAT IS MEASURED (perf_counter, normalized events already in memory so file and blob I/O, which dominate a Windows host, are not in the number):
  baseline   an empty pass over the same events (only the batch boundaries): the denominator of the added cost, NOT a throughput of anything;
  detectors  the same loop plus ``detectors.runtime.evaluate`` for every event with the tenant's detector set built from the registry (all implemented detectors enabled) and the state
             store flushed at each batch boundary (one row per changed key), on a temporary SQLite database;
  per type   which event types cost what (the detectors read only the types in their ``event_types``; every other event costs one set lookup per detector).
The result is the cost the detector step ADDS to one event in microseconds, next to the rule runtime's engine cost per event (6,400 events/s = 156 us, bench_rule_runtime.py); the end-to-end intake is bound by blob I/O and the database, far above both.

INPUTS (found, never generated): ``replay.wazuh_alerts`` over the non-TEST captures (the held-out TEST captures are refused by name) and the process-creation and network events of the real Empire
capture empire_msbuild_dcerpc_wmi_smb through the winlog normalizer, in event time order; events repeat with a new id when more are asked for than exist.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
import zipfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "datasets"))
TEST_CAPTURES = ("lsass", "mic", "wuauclt", "apt29_day1", "apt29_day2", "proxylogon")
POOLS = ("empire_shell_samr_EnumDomainUsers", "psh_python_webserver", "cmd_service_mod_fax", "empire_dcom_shellwindows")
assert not [p for p in POOLS for t in TEST_CAPTURES if t in p.lower()]
RULE_ENGINE_EVENTS_PER_S = 6400  # the rule runtime's measured engine rate (scripts/bench_rule_runtime.py, quiet box), the budget the detectors are compared with
MSBUILD = ROOT / "data" / "datasets" / "otrf-mordor-atomic" / "empire_msbuild_dcerpc_wmi_smb__lateral_movement_host.zip"


def environment() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="tp-bench-det-"))
    for k, v in {"TP_ENV": "test", "TP_DATABASE_URL": f"sqlite:///{(tmp / 'bench.db').as_posix()}", "TP_BLOB_DIR": str(tmp / "blobs"), "TP_JWT_SECRET": "bench-jwt-secret-0123456789abcdef0123456789",
                 "TP_RUN_TOKEN_SECRET": "bench-run-secret-0123456789abcdef0123456789", "TP_SECRETS_KEY": "bench-secrets-key-0123456789abcdef0123456789", "TP_SCHEDULER_ENABLED": "false"}.items():
        os.environ.setdefault(k, v)


def load_events() -> list:
    import replay
    from tp_normalization import normalize

    out = []
    for name in POOLS:
        try:
            docs = replay.wazuh_alerts(name, per_set=20000)
        except ValueError:
            continue
        for i, d in enumerate(docs):
            ev = normalize("wazuh", d, tenant_id="tnt_bench", raw_event_id=f"raw_{name}_{i}", event_id=f"evt_{name}_{i}").event
            if ev is not None:
                out.append(ev)
    if MSBUILD.is_file():
        import tempfile as tf

        with tf.TemporaryDirectory(prefix="tp-capture-") as tmp:
            z = zipfile.ZipFile(MSBUILD)
            member = z.namelist()[0]
            z.extract(member, tmp)
            raws = list(replay.RawFeed("atomic:msbuild", Path(tmp) / member, run_id="bench", retime=False, limit=None, anchor=datetime.now(UTC)).iter_events())
        for i, r in enumerate(raws):
            if str(r.get("EventID", r.get("event_id"))) in ("1", "3", "4688"):
                ev = normalize("winlog", r, tenant_id="tnt_bench", raw_event_id=f"raw_msb_{i}", event_id=f"evt_msb_{i}").event
                if ev is not None:
                    out.append(ev)
    out.sort(key=lambda e: e.event_time)
    return out


def repeat(events: list, n: int) -> list:
    out, k = [], 0
    while len(out) < n:
        shift = timedelta(days=k)
        for e in events:
            out.append(e.model_copy(update={"id": f"{e.id}.{k}", "event_time": e.event_time + shift, "raw_event_id": f"{e.raw_event_id}.{k}"}) if k else e)
            if len(out) >= n:
                break
        k += 1
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=20000)
    ap.add_argument("--batch", type=int, default=250)
    ap.add_argument("--out")
    a = ap.parse_args()
    environment()
    from tp_telemetry import utcnow
    from triagepilot_api.db.base import tenant_session
    from triagepilot_api.detectors import runtime, state
    from triagepilot_api.seed.demo_tenants import create_schema_if_needed

    create_schema_if_needed()
    base = load_events()
    events = repeat(base, a.events)
    types = Counter(e.event_type for e in events)
    tenant = "tnt_bench"
    ts = None
    with tenant_session(tenant) as db:
        ts = runtime.detectors_for(db, tenant)
    n_det = len(ts.detectors)

    def run(with_detectors: bool) -> tuple[float, int]:
        found = 0
        t0 = time.perf_counter()
        for i in range(0, len(events), a.batch):
            with tenant_session(tenant) as db:
                for ev in events[i:i + a.batch]:
                    if with_detectors:
                        found += len(runtime.evaluate(db, tenant, ev))
                if with_detectors:
                    state.flush(db, utcnow())
        return time.perf_counter() - t0, found

    run(True)  # warm-up (set build, imports)
    runs_base = [run(False)[0] for _ in range(3)]
    runs_det = []
    found = 0
    for _ in range(3):
        s, found = run(True)
        runs_det.append(s)
        with tenant_session(tenant) as db:
            state.forget_tenant(db, tenant)
    n = len(events)
    rate_b, rate_d = n / min(runs_base), n / min(runs_det)
    added_us = (1 / rate_d - 1 / rate_b) * 1e6
    result = {"events": n, "unique_events": len(base), "batch": a.batch, "detectors_enabled": n_det, "detector_ids": [d.id for d, _c in ts.detectors], "event_types": dict(types.most_common(12)),
              "detector_step_events_per_s": round(rate_d), "added_us_per_event": round(added_us, 1), "rule_engine_reference_us_per_event": round(1e6 / RULE_ENGINE_EVENTS_PER_S, 1),
              "added_vs_rule_engine": round(added_us / (1e6 / RULE_ENGINE_EVENTS_PER_S), 2), "findings_per_run": found, "python": sys.version.split()[0], "database": "sqlite"}
    print(json.dumps(result, indent=1))
    if a.out:
        Path(a.out).write_text(json.dumps(result, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
