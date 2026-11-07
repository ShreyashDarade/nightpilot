"""Benchmark of the rule runtime: the importable real SigmaHQ Windows rules (1,020 in the release on this machine; --rules 767 caps them at the ~767 the task named) against real Mordor events, measured three ways, with a profile of where the time goes.

    uv run python scripts/bench_rule_runtime.py                      # the full run (engine 15,000 events, intake 6,000), profiles included
    uv run python scripts/bench_rule_runtime.py --rules 767 --no-profile     # the same with exactly 767 rules (the first 767 in file order)
    uv run python scripts/bench_rule_runtime.py --events 5000 --intake-events 2000 --no-profile --out bench.json
    TP_BENCH=1 uv run pytest tests/contract/test_api_rule_runtime_bench.py -s    # the same numbers as assertions (the test imports run_all from here)

WHAT IS MEASURED
(a) the pure engine: ``rule_runtime.evaluate(ruleset, normalized_event)`` over normalized events (events/s, microseconds per event, p50/p95/p99, candidate rules per event type,
    the per-rule cost of the slowest predicates);
(b) the intake end to end, in process: ``ingest_service.ingest_batch`` (raw preservation, normalization, de-duplication, the rule runtime, storing under alerts, scoring,
    correlation, audit) in batches, for a tenant WITH the production rules and for an identically set up tenant WITHOUT any. The batches go to both tenants alternately (the
    order flips every batch) so growth of the database and warm-up affect both alike; the first batch of each (it also builds the rule set) is reported apart and left out of
    the steady-state rate;
(c) building the rule set: the cold first call (YAML parse + compile of every rule + ATT&CK id resolution), peak memory of that build, the call served from the process cache
    (one signature query per database session), and the repeat inside one session.
Then (d) cProfile of the pure-engine loop and of the intake loop (top 15 by cumulative time), printed here, never asserted.

WHAT IS NOT MEASURED, ON PURPOSE
* Promotion. The rules are inserted as PRODUCTION rows straight through the ORM (``DetectionRuleRow``: status 'production', fixtures [], the real YAML and the level and ATT&CK
  ids the validator reads from the document) in a fresh tenant. Pushing 767 rules through the two-person import -> test -> promote gate is not what is being timed; the rows are
  what that gate produces, and the runtime reads nothing else.
* HTTP, authentication and the idempotency store: ``ingest_batch`` is called directly. The route adds a constant cost per request, not per rule.
* PostgreSQL. Unless TP_DATABASE_URL is set the intake runs on a temporary SQLite file, which has one writer and no row level security. The WITH/WITHOUT ratio is the meaningful
  number there; absolute intake events/s on PostgreSQL differ.

INPUTS (found, never generated): the product's importable SigmaHQ rules under ``rules/windows`` (``tp_enrichment.sigma.validate_sigma`` accepts them AND
``sigma_engine.compile_rule`` compiles them; level medium or higher; status stable or test) and ``replay.wazuh_alerts`` over four Mordor captures. Events are used in
round-robin order across the captures; when more events are asked for than the captures hold they repeat with a unique document id per repetition (never a duplicate).
"""

from __future__ import annotations

import argparse
import cProfile
import io
import json
import os
import pstats
import sys
import tempfile
import time
import tracemalloc
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "datasets"))

# Held-out TEST captures of lane AI's pre-registration (docs/audit/plan-AI.txt UPDATE 10): never a source of fixtures, rules or benchmark events, refused by name.
TEST_CAPTURES = ("lsass", "mic", "wuauclt", "apt29_day1", "apt29_day2", "proxylogon")
DEV_DATASETS = ("empire_shell_samr_EnumDomainUsers", "psh_python_webserver", "cmd_service_mod_fax")  # the OTRF Mordor atomic captures of the DEV split
# the other pools the pre-registration allows (the EVTX set with 'Lsass' in its name is left out: a name check cannot tell it from the held-out lsass capture): one more atomic capture that is not a TEST capture, and the EVTX-ATTACK-SAMPLES sets
OTHER_POOLS = ("empire_dcom_shellwindows", "evtx:Command_and_Control_DE_sysmon-3-rdp-tun", "evtx:Defense_Evasion_DE_xp_cmdshell_enabled_MSSQL_EID_15457", "evtx:Discovery_discovery_bloodhound", "evtx:Execution_exec_sysmon_1_7_jscript9_defense_evasion", "evtx:Lateral_Movement_LM_impacket_docmexec_mmc_sysmon_01", "evtx:Persistence_persist_valid_account_guest_rid_hijack", "evtx:Privilege_Escalation_Sysmon_UACME_38")
DATASETS = (*DEV_DATASETS, *OTHER_POOLS)
assert not [d for d in DATASETS for t in TEST_CAPTURES if t in d.lower()], "a held-out TEST capture is not a source for the benchmark"
LEVELS_OK = ("medium", "high", "critical")
STATUS_OK = ("stable", "test")
DEFAULT_EVENTS = 15_000
DEFAULT_INTAKE_EVENTS = 6_000
DEFAULT_BATCH = 250
THRESHOLDS = {"engine_eps": 2_000.0, "intake_with_rules_eps": 1_000.0, "max_slowdown": 3.0}


# ------------------------------------------------------------------------------------------------------------------------ small helpers


def prepare_environment() -> Path:
    """The environment of tests/contract/conftest.py (a temporary SQLite database and blob directory), for the command line. Existing TP_* values win."""
    tmp = Path(tempfile.mkdtemp(prefix="tp-bench-"))
    for k, v in {
        "TP_ENV": "test", "TP_DATABASE_URL": f"sqlite:///{(tmp / 'bench.db').as_posix()}", "TP_BLOB_DIR": str(tmp / "blobs"),
        "TP_JWT_SECRET": "bench-jwt-secret-0123456789abcdef0123456789", "TP_RUN_TOKEN_SECRET": "bench-run-secret-0123456789abcdef0123456789",
        "TP_SCHEDULER_ENABLED": "false", "TP_RUN_EXECUTOR": "sync", "TP_SECRETS_KEY": "bench-secrets-key-0123456789abcdef0123456789",
        "TP_AUDIT_CHAIN_MODE": "inline", "TP_INCIDENT_REFRESH": "inline",
    }.items():
        os.environ.setdefault(k, v)
    return tmp


def rss_mb() -> float | None:
    """Resident memory of this process in MB (Windows working set, or /proc VmRSS); None where neither is available."""
    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            class Counters(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

            kernel, psapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
            kernel.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
            c = Counters()
            c.cb = ctypes.sizeof(c)
            if not psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(c), c.cb):
                return None
            return round(c.WorkingSetSize / 1e6, 1)
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1e3, 1)
    except Exception:  # noqa: BLE001 - a measurement aid, never a failure
        return None
    return None


def pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    return s[min(len(s) - 1, int(p * (len(s) - 1) + 0.5))]


def profile_top(fn, *, top: int = 15) -> str:  # noqa: ANN001
    """Run ``fn`` under cProfile and return the top ``top`` functions by cumulative time as text."""
    pr = cProfile.Profile()
    pr.enable()
    try:
        fn()
    finally:
        pr.disable()
    out = io.StringIO()
    pstats.Stats(pr, stream=out).strip_dirs().sort_stats("cumulative").print_stats(top)
    return out.getvalue()


# ------------------------------------------------------------------------------------------------------------------------ inputs


def load_rules() -> list[dict[str, Any]]:
    """The importable SigmaHQ Windows rules: [{sigma_id, doc, text, techniques, warnings}], medium+ and stable/test, accepted by the validator and compiled by the engine."""
    import yaml
    from real_inputs import sigma_rules
    from tp_enrichment.sigma import validate_sigma
    from triagepilot_api.detection import sigma_engine

    out, seen = [], set()
    for _path, text in sigma_rules(under="rules/windows"):
        doc = yaml.safe_load(text)
        if not isinstance(doc, dict) or str(doc.get("level", "")).lower() not in LEVELS_OK or str(doc.get("status", "")).lower() not in STATUS_OK:
            continue
        try:
            v = validate_sigma(doc)
            if not v.ok:
                continue
            sigma_engine.compile_rule(doc)
            sigma_id = str(uuid.UUID(str(doc.get("id") or "")))
        except Exception:  # noqa: BLE001 - not importable by the product
            continue
        if sigma_id in seen:
            continue
        seen.add(sigma_id)
        out.append({"sigma_id": sigma_id, "doc": doc, "text": text, "techniques": [t.id for t in v.attack.techniques], "warnings": v.warnings})
    return out


def load_events(total: int, *, per_set: int = 20_000) -> tuple[list[dict], dict[str, int]]:
    """``total`` Wazuh-shaped documents of real Mordor events, round-robin over the captures, each with a unique document id. Returns (docs, {capture: documents available})."""
    from replay import wazuh_alerts

    pools: dict[str, list[dict]] = {}
    for name in DATASETS:
        try:
            pools[name] = wazuh_alerts(name, per_set=per_set, data=ROOT / "data" / "datasets")
        except ValueError as e:  # a capture that is not on this machine: reported by the caller through the counts
            print(f"  (capture {name} unavailable: {e})", file=sys.stderr)
    base: list[dict] = []
    for i in range(max((len(p) for p in pools.values()), default=0)):
        for p in pools.values():
            if i < len(p):
                base.append(p[i])
    docs: list[dict] = []
    for k in range(total if base else 0):
        d = dict(base[k % len(base)])
        rep = k // len(base)
        if rep:
            d["id"] = f"bench{rep}-{d.get('id')}"
        docs.append(d)
    return docs, {n: len(p) for n, p in pools.items()}


def normalize_all(docs: list[dict]) -> tuple[list[Any], int]:
    """(normalized events, number of documents the normalizer refused)."""
    from tp_normalization import normalize

    events, refused = [], 0
    for i, d in enumerate(docs):
        res = normalize("wazuh", d, tenant_id="tnt_bench", raw_event_id=f"raw_{i}", event_id=f"evt_{i}")
        if res.event is None:
            refused += 1
        else:
            events.append(res.event)
    return events, refused


# ------------------------------------------------------------------------------------------------------------------------ tenants and rules


def make_tenant(label: str) -> str:
    from tp_telemetry import new_id
    from triagepilot_api.db.base import system_session
    from triagepilot_api.db.models import TenantRow

    tid = new_id("tnt").replace("-", "_")[:30] + "_" + label
    with system_session() as db:
        db.add(TenantRow(id=tid, name=tid))
    return tid


def insert_production_rules(tenant_id: str, rules: list[dict[str, Any]]) -> int:
    """Production rows straight through the ORM (see the module docstring: the promotion gate is not what is measured)."""
    from tp_telemetry import new_id, utcnow
    from triagepilot_api.db.base import tenant_session
    from triagepilot_api.db.models import DetectionRuleRow

    now = utcnow()
    with tenant_session(tenant_id) as db:
        for r in rules:
            doc = r["doc"]
            db.add(DetectionRuleRow(
                id=new_id("rule"), tenant_id=tenant_id, sigma_id=r["sigma_id"], title=str(doc["title"]).strip()[:300], level=str(doc.get("level")).lower(), status="production", version=1,
                techniques=r["techniques"], source=str(doc.get("author") or "imported")[:200], license=str(doc.get("license") or "unspecified")[:100], yaml=r["text"], fixtures=[],
                validation={"warnings": r["warnings"]}, last_test=None, promotion=None, promoted_by="bench", created_by="bench", created_at=now, updated_at=now,
            ))
    return len(rules)


# ------------------------------------------------------------------------------------------------------------------------ (c) building the rule set


def bench_build(tenant_id: str) -> dict[str, Any]:
    from triagepilot_api.db.base import tenant_session
    from triagepilot_api.detection import rule_runtime

    rule_runtime.forget(tenant_id)
    rss0 = rss_mb()
    with tenant_session(tenant_id, read_only=True) as db:
        t0 = time.perf_counter()
        rs = rule_runtime.ruleset(db, tenant_id)
        cold_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        rule_runtime.ruleset(db, tenant_id)
        memo_us = (time.perf_counter() - t0) * 1e6
    rss1 = rss_mb()
    with tenant_session(tenant_id, read_only=True) as db:  # a new session: the process cache answers after the signature query
        t0 = time.perf_counter()
        rule_runtime.ruleset(db, tenant_id)
        cached_ms = (time.perf_counter() - t0) * 1e3
    rule_runtime.forget(tenant_id)
    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    with tenant_session(tenant_id, read_only=True) as db:
        rs2 = rule_runtime.ruleset(db, tenant_id)
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert rs2.count == rs.count
    return {
        "rules_loaded": rs.count, "rules_not_loaded": len(rs.skipped), "typed_indexes": len(rs.by_type), "untyped_rules": len(rs.untyped),
        "cold_build_s": round(cold_s, 3), "cold_build_ms_per_rule": round(cold_s * 1e3 / max(rs.count, 1), 2), "cached_new_session_ms": round(cached_ms, 3),
        "memo_same_session_us": round(memo_us, 2), "rss_before_mb": rss0, "rss_after_build_mb": rss1, "rss_growth_mb": None if rss0 is None or rss1 is None else round(rss1 - rss0, 1),
        "ruleset_traced_mb": round((current - before) / 1e6, 2), "build_peak_traced_mb": round((peak - before) / 1e6, 2),
    }


# ------------------------------------------------------------------------------------------------------------------------ (a) the pure engine


def _evaluate_all(rs: Any, events: list[Any]) -> int:  # noqa: ANN401
    from triagepilot_api.detection import rule_runtime

    hits = 0
    for ev in events:
        hits += len(rule_runtime.evaluate(rs, ev))
    return hits


def rule_costs(rs: Any, events: list[Any], *, top: int = 10) -> dict[str, Any]:  # noqa: ANN401
    """Time every candidate predicate call over ``events``: which rules cost the most and how concentrated the cost is."""
    spent: Counter = Counter()
    calls: Counter = Counter()
    for ev in events:
        if ev.event_type == "detection":
            continue
        for rule in rs.candidates(ev.event_type):
            t0 = time.perf_counter()
            try:
                rule.predicate(ev)
            except Exception:  # noqa: BLE001 - the runtime skips such a rule for the event
                pass
            spent[rule.id] += time.perf_counter() - t0
            calls[rule.id] += 1
    total = sum(spent.values()) or 1.0
    ranked = spent.most_common()
    n = len(ranked)
    share = lambda k: round(100 * sum(v for _, v in ranked[:k]) / total, 1)  # noqa: E731
    return {
        "events_sampled": len(events), "predicate_calls": sum(calls.values()), "mean_us_per_call": round(total * 1e6 / max(sum(calls.values()), 1), 2),
        "top_rules": [{"title": rs.rules[rid].title[:90], "level": rs.rules[rid].level, "total_ms": round(s * 1e3, 1), "us_per_call": round(s * 1e6 / calls[rid], 1),
                       "event_types": sorted(rs.rules[rid].event_types or [])} for rid, s in ranked[:top]],
        "cost_share_top10_pct": share(10), "cost_share_top_5pct_of_rules_pct": share(max(1, n // 20)), "cost_share_top_20pct_of_rules_pct": share(max(1, n // 5)),
    }


def bench_engine(rs: Any, events: list[Any], *, cost_sample: int = 3000) -> dict[str, Any]:  # noqa: ANN401
    from triagepilot_api.detection import rule_runtime

    _evaluate_all(rs, events[: min(1000, len(events))])  # warm-up: lazily built regexes, caches
    t0 = time.perf_counter()
    hits = _evaluate_all(rs, events)
    total_s = time.perf_counter() - t0
    per_event: list[float] = []
    by_type: dict[str, dict[str, Any]] = {}
    events_with_hit = 0
    for ev in events:
        t1 = time.perf_counter()
        h = rule_runtime.evaluate(rs, ev)
        per_event.append((time.perf_counter() - t1) * 1e6)
        d = by_type.setdefault(ev.event_type, {"events": 0, "candidate_rules": len(rs.candidates(ev.event_type)), "hits": 0, "total_us": 0.0})
        d["events"] += 1
        d["hits"] += len(h)
        d["total_us"] += per_event[-1]
        events_with_hit += bool(h)
    for d in by_type.values():
        d["mean_us_per_event"] = round(d.pop("total_us") / d["events"], 1)
    n = len(events)
    mean_candidates = sum(d["events"] * d["candidate_rules"] for d in by_type.values()) / max(n, 1)
    return {
        "events": n, "seconds": round(total_s, 3), "events_per_s": round(n / total_s, 1) if total_s else 0.0, "us_per_event_mean": round(total_s * 1e6 / max(n, 1), 1),
        "us_per_event_p50": round(pct(per_event, 0.50), 1), "us_per_event_p95": round(pct(per_event, 0.95), 1), "us_per_event_p99": round(pct(per_event, 0.99), 1),
        "us_per_event_max": round(max(per_event, default=0.0), 1), "rule_hits": hits, "events_with_a_hit": events_with_hit, "mean_candidate_rules_per_event": round(mean_candidates, 1),
        "rules_that_raised": len(rule_runtime._warned), "by_event_type": dict(sorted(by_type.items(), key=lambda kv: -kv[1]["events"])),
        "rule_costs": rule_costs(rs, events[:cost_sample]),
    }


# ------------------------------------------------------------------------------------------------------------------------ (b) the intake


def _ingest(tenant_id: str, batch: list[dict], n: int) -> dict[str, Any]:
    from triagepilot_api.db.base import tenant_session
    from triagepilot_api.intake.ingest_service import ingest_batch

    with tenant_session(tenant_id) as db:  # commit at exit is part of the batch
        return ingest_batch(db, tenant_id=tenant_id, actor="bench", source="wazuh", events=batch, ingest_key=f"bench-{n}", correlation_id=f"bench-{n}", source_ip=None)


def _tally(first: dict[str, Any], steady: dict[str, Any]) -> dict[str, Any]:
    return {"first_batch_s": round(first["s"], 3), "first_batch_events": first["events"], "steady_events": steady["events"], "steady_seconds": round(steady["s"], 3),
            "steady_events_per_s": round(steady["events"] / steady["s"], 1) if steady["s"] else 0.0, "batch_ms_p50": round(pct(steady["ms"], 0.5), 1),
            "batch_ms_p95": round(pct(steady["ms"], 0.95), 1), "accepted": first["accepted"] + steady["accepted"], "duplicates": first["duplicates"] + steady["duplicates"],
            "rejected": first["rejected"] + steady["rejected"]}


def bench_intake(docs: list[dict], with_tid: str, without_tid: str, *, batch_size: int = DEFAULT_BATCH) -> dict[str, Any]:
    """The same batches to both tenants, alternately (the order flips every batch)."""
    acc = {label: {"first": {"s": 0.0, "events": 0, "accepted": 0, "duplicates": 0, "rejected": 0}, "steady": {"s": 0.0, "events": 0, "accepted": 0, "duplicates": 0, "rejected": 0, "ms": []}}
           for label in ("with", "without")}
    tenants = {"with": with_tid, "without": without_tid}
    batches = [docs[i:i + batch_size] for i in range(0, len(docs), batch_size)]
    for n, batch in enumerate(batches):
        for label in (("without", "with") if n % 2 == 0 else ("with", "without")):
            t0 = time.perf_counter()
            res = _ingest(tenants[label], batch, n)
            dt = time.perf_counter() - t0
            part = acc[label]["first" if n == 0 else "steady"]
            part["s"] += dt
            part["events"] += len(batch)
            part["accepted"] += res["accepted"]
            part["duplicates"] += res["duplicates"]
            part["rejected"] += len(res["rejected"])
            if n:
                part["ms"].append(dt * 1e3)
    out = {label: _tally(a["first"], a["steady"]) for label, a in acc.items()}
    w, wo = out["with"]["steady_events_per_s"], out["without"]["steady_events_per_s"]
    out["batch_size"], out["batches"] = batch_size, len(batches)
    out["slowdown_x"] = round(wo / w, 2) if w else None
    out["overhead_ms_per_event"] = round(1e3 / w - 1e3 / wo, 3) if w and wo else None
    out["rule_alerts_in_with_tenant"], out["findings_in_with_tenant"] = _rule_outputs(with_tid)
    out["rule_alerts_in_without_tenant"], out["findings_in_without_tenant"] = _rule_outputs(without_tid)
    return out


def _rule_outputs(tenant_id: str) -> tuple[int, int]:
    from sqlalchemy import func, select
    from triagepilot_api.db.base import tenant_session
    from triagepilot_api.db.models import AlertRow, NormalizedEventRow

    with tenant_session(tenant_id, read_only=True) as db:
        alerts = db.execute(select(func.count()).select_from(AlertRow).where(AlertRow.tenant_id == tenant_id, AlertRow.detection.is_not(None))).scalar_one()
        findings = db.execute(select(func.count()).select_from(NormalizedEventRow).where(NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.event_type == "detection")).scalar_one()
    return int(alerts), int(findings)


# ------------------------------------------------------------------------------------------------------------------------ everything


def run_all(*, events_total: int = DEFAULT_EVENTS, intake_events: int = DEFAULT_INTAKE_EVENTS, batch_size: int = DEFAULT_BATCH, profile: bool = False, max_rules: int | None = None, log=print) -> dict[str, Any]:  # noqa: ANN001
    """Needs an initialised database (the command line prepares a temporary one; the test uses the contract suite's). Returns every measurement as one dict."""
    from triagepilot_api.db.base import tenant_session
    from triagepilot_api.detection import rule_runtime

    result: dict[str, Any] = {"thresholds": dict(THRESHOLDS), "python": sys.version.split()[0], "cpu_count": os.cpu_count(), "database": "postgresql" if os.environ.get("TP_DATABASE_URL", "").startswith("postgres") else "sqlite"}
    t0 = time.perf_counter()
    rules = load_rules()[:max_rules]
    result["rules"] = {"importable": len(rules), "load_s": round(time.perf_counter() - t0, 1)}
    log(f"rules: {len(rules)} importable SigmaHQ Windows rules ({result['rules']['load_s']} s)")
    t0 = time.perf_counter()
    docs, available = load_events(max(events_total, intake_events))
    result["events"] = {"requested": max(events_total, intake_events), "loaded": len(docs), "available_per_capture": available, "load_s": round(time.perf_counter() - t0, 1)}
    log(f"events: {len(docs)} Wazuh-shaped Mordor documents from {available} ({result['events']['load_s']} s)")
    if not rules or not docs:
        result["error"] = "no rules or no events on this machine (data/datasets)"
        return result

    with_tid, without_tid, profile_tid = make_tenant("rules"), make_tenant("plain"), make_tenant("prof")
    insert_production_rules(with_tid, rules)
    insert_production_rules(profile_tid, rules)
    result["build"] = bench_build(with_tid)
    log(f"ruleset: {json.dumps(result['build'])}")
    with tenant_session(with_tid, read_only=True) as db:
        rs = rule_runtime.ruleset(db, with_tid)

    t0 = time.perf_counter()
    events, refused = normalize_all(docs[:events_total])
    result["normalized"] = {"events": len(events), "refused_by_the_normalizer": refused, "seconds": round(time.perf_counter() - t0, 1), "rss_mb": rss_mb()}
    log(f"normalized {len(events)} events (+{refused} refused) in {result['normalized']['seconds']} s, rss {result['normalized']['rss_mb']} MB")
    result["engine"] = bench_engine(rs, events)
    log(f"engine: {result['engine']['events_per_s']} events/s, {result['engine']['us_per_event_mean']} us/event (p99 {result['engine']['us_per_event_p99']})")

    result["intake"] = bench_intake(docs[:intake_events], with_tid, without_tid, batch_size=batch_size)
    i = result["intake"]
    log(f"intake: with rules {i['with']['steady_events_per_s']} ev/s, without {i['without']['steady_events_per_s']} ev/s, slowdown {i['slowdown_x']}x, rule alerts {i['rule_alerts_in_with_tenant']}")
    result["peak_rss_mb"] = rss_mb()

    if profile:
        result["profiles"] = {
            "engine_first_3000_events": profile_top(lambda: _evaluate_all(rs, events[:3000])),
            "intake_first_2000_events_with_rules": profile_top(lambda: [_ingest(profile_tid, docs[k:k + batch_size], k) for k in range(0, min(2000, len(docs)), batch_size)]),
        }
    return result


def summarize(r: dict[str, Any]) -> str:
    if "error" in r:
        return r["error"]
    e, i, b, t = r["engine"], r["intake"], r["build"], r["thresholds"]
    ok = lambda cond: "PASS" if cond else "FAIL"  # noqa: E731
    lines = [
        "", "=" * 100, f"RULE RUNTIME BENCHMARK  ({r['rules']['importable']} rules, {r['engine']['events']} engine events, {i['with']['steady_events'] + i['with']['first_batch_events']} intake events)", "=" * 100,
        f"(a) engine   {e['events_per_s']:>9} events/s  {e['us_per_event_mean']:>8} us/event  p50 {e['us_per_event_p50']}  p95 {e['us_per_event_p95']}  p99 {e['us_per_event_p99']}  "
        f"candidates/event {e['mean_candidate_rules_per_event']}   [{ok(e['events_per_s'] >= t['engine_eps'])} >= {t['engine_eps']:.0f}]",
        f"(b) intake   with rules {i['with']['steady_events_per_s']} ev/s | without {i['without']['steady_events_per_s']} ev/s | slowdown {i['slowdown_x']}x | +{i['overhead_ms_per_event']} ms/event"
        f"   [{ok(i['with']['steady_events_per_s'] >= t['intake_with_rules_eps'])} >= {t['intake_with_rules_eps']:.0f} ev/s] [{ok((i['slowdown_x'] or 99) <= t['max_slowdown'])} <= {t['max_slowdown']}x]",
        f"(c) ruleset  cold build {b['cold_build_s']} s ({b['cold_build_ms_per_rule']} ms/rule), cached new session {b['cached_new_session_ms']} ms, same session {b['memo_same_session_us']} us, "
        f"memory {b['ruleset_traced_mb']} MB retained / {b['build_peak_traced_mb']} MB peak (tracemalloc), rss growth {b['rss_growth_mb']} MB",
        "    event types (events, candidate rules, hits, mean us):",
    ]
    for name, d in list(e["by_event_type"].items())[:12]:
        lines.append(f"      {name:<28} {d['events']:>7} {d['candidate_rules']:>5} {d['hits']:>7} {d['mean_us_per_event']:>9}")
    c = e["rule_costs"]
    lines.append(f"    predicate cost over {c['events_sampled']} events: mean {c['mean_us_per_call']} us/call; top 10 rules = {c['cost_share_top10_pct']}% of the time, top 5% of rules = "
                 f"{c['cost_share_top_5pct_of_rules_pct']}%, top 20% = {c['cost_share_top_20pct_of_rules_pct']}%")
    for x in c["top_rules"]:
        lines.append(f"      {x['us_per_call']:>8} us/call {x['total_ms']:>8} ms  {x['level']:<8} {x['title']}")
    for name, text in r.get("profiles", {}).items():
        lines += ["", f"--- cProfile, top 15 by cumulative time: {name} ---", text.rstrip()]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--events", type=int, default=DEFAULT_EVENTS, help="events for the pure-engine measurement (default %(default)s)")
    ap.add_argument("--intake-events", type=int, default=DEFAULT_INTAKE_EVENTS, help="events per tenant for the intake measurement (default %(default)s)")
    ap.add_argument("--batch", type=int, default=DEFAULT_BATCH, help="intake batch size, 200-500 (default %(default)s)")
    ap.add_argument("--rules", type=int, default=None, help="use only the first N importable rules (default: all)")
    ap.add_argument("--no-profile", action="store_true", help="skip the two cProfile runs")
    ap.add_argument("--out", help="write every measurement as JSON to this file")
    args = ap.parse_args(argv)
    os.chdir(ROOT)
    tmp = prepare_environment()
    from triagepilot_api.seed.demo_tenants import create_schema_if_needed

    create_schema_if_needed()
    print(f"scratch directory {tmp} (database and blobs; safe to delete afterwards)")
    r = run_all(events_total=args.events, intake_events=args.intake_events, batch_size=args.batch, profile=not args.no_profile, max_rules=args.rules)
    print(summarize(r))
    if args.out:
        Path(args.out).write_text(json.dumps({k: v for k, v in r.items() if k != "profiles"}, indent=1, default=str), encoding="utf-8")
    return 1 if "error" in r else 0


if __name__ == "__main__":
    raise SystemExit(main())
