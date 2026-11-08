"""Ingest profile and curves of the async consumer path: accept -> in-process queue -> IntakeConsumer on Postgres as the NON-owner application role, with the load-test event generator.

This is the harness behind evals/reports/sizing_model.md. It replays scripts/loadtest/triagepilot.js's wazuh events (8 rules, 400 hosts, 250 public IPs, 50 users) through the real intake
path, two tenants in turn at a fixed event rate per tenant (event time advances in real-time spacing, so host / user / ip fan-out windows behave as in the gate), and prints per-step CPU,
wall, statements, chunk sizes, drain turns, refresh lag, and (on request) cProfile and the statement shapes. Use it through ``python -m evals.perf.pg_driver`` (it builds the database); run
directly it needs TP_PROF_APP_DB pointing at a migrated, seeded database:

    TP_PROF_APP_DB=postgresql+psycopg://triagepilot_app:...@127.0.0.1:55432/<db> CURVE=40 python AI/evals/perf/ingest_profile.py 1000

Options (environment): CURVE=<steps> with CURVE_STEP=<events per step, 1000>; BATCH (events per accepted batch, 500), SPACING=1 and SPACING_EPS (50 per tenant), WARM (warm-up events),
TP_PROF_TREE=<exported source tree> (profile another commit: ``git archive <ref> apps services packages | tar -x -C <dir>``), PROFILE_STEPS=a,b (cProfile these steps) with PROF_OUT_BASE and
SHAPES_PROF=1 (statement shapes with row counts), ALT_EVERY/ALT_CHUNK/BASE_CHUNK or CHUNK_CYCLE=100,200,300 (write chunk per step), LRU_TOGGLE=1 (is_public_ip cached on even steps, uncached
on odd), AUDIT_WRITERS/AUDIT_RATE/AUDIT_TX_EVENTS (concurrent audited writes, with the deferred-chain chainer), IDLE_TICKS=0 (no idle ticks between steps), QUIET=1. A step prints one
CONSUME line (ms wall and CPU per event, statements per event), a CHUNKS line (chunk sizes and turn wall) and, with the deferred refresh, DRAIN / LANE lines; VARIANT lines name the arm of a
paired option. ``python -m evals.perf.summarise <output files>`` turns those into tables.
"""

import collections
import cProfile
import glob
import io
import os
import pstats
import random
import re
import sys
import tempfile
import time
from datetime import UTC
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[3])  # repository root (this file is AI/evals/perf/ingest_profile.py)


def _tree_paths(tree: str) -> list[str]:
    """Source roots of a tree: the tree, AI/ (home of `evals`) and every workspace member, in the current layout
    (Backend/, AI/, Connectors-MCP/, Security/) or the old one (apps/, packages/, services/) for a baseline checkout."""
    out = [tree, tree + "/AI"]
    for g in ("Backend", "AI", "Connectors-MCP", "Security", "apps", "packages", "services"):
        out += sorted(os.path.dirname(f) for f in glob.glob(f"{tree}/{g}/*/pyproject.toml") if os.path.basename(os.path.dirname(f)) != "evals")
    return out


sys.path[:0] = _tree_paths(ROOT)
os.environ.update(
    {
        "TP_ENV": "test",
        "TP_BLOB_DIR": str(Path(tempfile.mkdtemp(prefix="tp-perf-")) / "blobs"),
        "TP_JWT_SECRET": "perf-only-jwt-secret-0123456789abcdef0123456789",
        "TP_RUN_TOKEN_SECRET": "perf-only-run-secret-0123456789abcdef0123456789",
        "TP_LOGIN_RATE_LIMIT_PER_MIN": "100000",
        "TP_SCHEDULER_ENABLED": "false",
        "TP_SECRETS_KEY": "perf-only-secrets-master-key-0123456789abcdef0123456789",
    }
)  # (before triagepilot_api is imported)
if os.environ.get("TP_PROF_TREE"):
    sys.path[:0] = _tree_paths(os.environ["TP_PROF_TREE"])
if os.environ.get("TP_PROF_API_DIR"):
    sys.path.insert(0, os.environ["TP_PROF_API_DIR"])

APP_URL = os.environ.get(
    "TP_PROF_APP_DB", "postgresql+psycopg://triagepilot_app:profapp@127.0.0.1:55432/tp_ing"
)
os.environ["TP_DATABASE_URL"] = APP_URL
os.environ.update({"TP_INGEST_MODE": "async", "TP_QUEUE_BACKEND": "memory", "TP_INTAKE_CONSUMERS": "0"})

import threading  # noqa: E402

from sqlalchemy import event  # noqa: E402

from triagepilot.ingestion import InProcessQueue  # noqa: E402
from triagepilot_api.db.base import get_engine, tenant_session  # noqa: E402
from triagepilot_api.detection import correlation_bound as _cb  # noqa: E402
from triagepilot_api.detection import incidents as _inc  # noqa: E402
from triagepilot_api.intake import async_intake as intake  # noqa: E402
from triagepilot_api.intake import pipeline as _pl  # noqa: E402
from triagepilot_api.intake.pipeline import IdFactory  # noqa: E402

PH: dict = {}
CHUNKS: list = []


def _timed(label, fn):
    def w(*a, **k):
        t0 = time.process_time()
        try:
            return fn(*a, **k)
        finally:
            r = PH.setdefault(label, [0, 0.0])
            r[0] += 1
            r[1] += time.process_time() - t0

    w.__name__ = getattr(fn, "__name__", label)
    return w


_PHASED = {}
for _m, _names in (
    (
        _inc,
        (
            "refresh_incidents",
            "_components",
            "_member_event_ids",
            "_signature",
            "_score_incident",
            "_load_events",
            "open_member_sets",
        ),
    ),
    (
        _pl,
        (
            "correlate_batch",
            "finalize_alerts",
            "score_alert",
            "process_raw",
            "finish_batch",
            "preload_batch",
            "_facts",
            "correlate",
            "open_component_lookup",
            "insert_links",
            "without_hubs",
        ),
    ),
):
    for _n in _names:
        _f = getattr(_m, _n, None)
        if _f is not None:
            _PHASED[_f] = _timed(f"{_m.__name__.rsplit('.', 1)[-1]}.{_n}", _f)
for _mod in list(sys.modules.values()):
    if _mod is not None and getattr(_mod, "__name__", "").startswith("triagepilot_api"):
        for _k, _v in list(vars(_mod).items()):
            if callable(_v) and _v in _PHASED:
                setattr(_mod, _k, _PHASED[_v])
HUB = {"none": 0, "empty": 0, "tech": 0}
_src = _cb.FanoutBound.sources


def _sources(self, subject, kind, value):
    t0 = time.process_time()
    r = _src(self, subject, kind, value)
    r2 = PH.setdefault("hub:FanoutBound.sources", [0, 0.0])
    r2[0] += 1
    r2[1] += time.process_time() - t0
    HUB["none" if r is None else ("empty" if not r else "tech")] += 1
    return r


_cb.FanoutBound.sources = _sources
_cb.FanoutBound._times = _timed("hub:FanoutBound._times", _cb.FanoutBound._times)
_cb.SizeBound.allow = _timed("hub:SizeBound.allow", _cb.SizeBound.allow)
try:
    from triagepilot_api.core import metrics as _mt
    from triagepilot_api.detection import incident_refresh as _ir
except ImportError:
    _ir = None
DRAINS: list = []
LAGS: list = []
if _ir is not None:
    _dt0 = _ir._drain_turn

    def _drain_turn_t(*a, **k):
        t0 = time.perf_counter()
        n = _dt0(*a, **k)
        if n and n > 0:
            DRAINS.append((time.perf_counter() - t0, n))
        return n

    _ir._drain_turn = _drain_turn_t
    if getattr(_mt.INC_LAG, "_labelnames", ()):
        _labels0 = _mt.INC_LAG.labels

        class _LagChild:
            def __init__(self, child, lane):
                self.child, self.lane = child, lane

            def observe(self, v, *a, **k):
                LAGS.append((self.lane, v))
                return self.child.observe(v, *a, **k)

        _mt.INC_LAG.labels = lambda *lv, **kw: _LagChild(_labels0(*lv, **kw), lv[0] if lv else kw.get("lane"))
    else:
        _lag0 = _mt.INC_LAG.observe

        def _lag_t(v, *a, **k):
            LAGS.append(("all", v))
            return _lag0(v, *a, **k)

        _mt.INC_LAG.observe = _lag_t

import random as _rnd  # noqa: E402

from triagepilot_api.db.base import tenant_session as _ts  # noqa: E402
from triagepilot_api.trust import audit as _au  # noqa: E402

AW_LAT: list = []
AW_WAIT: dict = {"consumer": [], "writer": [], "chainer": []}
_lh0 = _au._lock_head


def _lh_t(session, tenant_id):
    t0 = time.perf_counter()
    try:
        return _lh0(session, tenant_id)
    finally:
        nm = threading.current_thread().name
        AW_WAIT["writer" if nm.startswith("auditw") else "chainer" if nm == "chainer" else "consumer"].append(
            time.perf_counter() - t0
        )


_au._lock_head = _lh_t
_AW_STOP = threading.Event()


def _writer(i: int, n_writers: int):
    rate = float(os.environ.get("AUDIT_RATE", "20")) / max(1, n_writers)
    r = _rnd.Random(i)
    while not _AW_STOP.is_set():
        time.sleep(r.expovariate(rate) if rate > 0 else 1.0)
        tid = r.choice(["tnt_acme", "tnt_globex"])
        t0 = time.perf_counter()
        try:
            with _ts(tid) as db:
                for k in range(int(os.environ.get("AUDIT_TX_EVENTS", "2"))):
                    _au.record(
                        db,
                        tenant_id=tid,
                        actor="usr_harness",
                        action="harness.write",
                        resource=f"r{i}",
                        correlation_id=f"c{i}-{k}",
                    )
        except Exception as e:  # noqa: BLE001
            AW_LAT.append(("err", repr(e)[:80]))
            continue
        AW_LAT.append(("ok", time.perf_counter() - t0))


def _chainer():
    while not _AW_STOP.is_set():
        time.sleep(float(os.environ.get("AUDIT_CHAIN_INTERVAL", "1.0")))
        try:
            _au.run_due()
        except Exception as e:  # noqa: BLE001
            AW_LAT.append(("chainer_err", repr(e)[:80]))


if int(os.environ.get("AUDIT_WRITERS", "0")) > 0:
    for _i in range(int(os.environ["AUDIT_WRITERS"])):
        threading.Thread(
            target=_writer, args=(_i, int(os.environ["AUDIT_WRITERS"])), name=f"auditw{_i}", daemon=True
        ).start()
    if hasattr(_au, "run_due") and os.environ.get("TP_AUDIT_CHAIN_MODE", "deferred") != "inline":
        threading.Thread(target=_chainer, name="chainer", daemon=True).start()

NEW_FRAC = float(os.environ.get("NEW_FRAC", "0.4"))
BATCH = int(os.environ.get("BATCH", "200"))
QUIET = os.environ.get("QUIET") == "1"
N = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
USE_PROFILE = len(sys.argv) > 2 and sys.argv[2] == "cprofile"
TENANTS = ["tnt_acme", "tnt_globex"]
rng = random.Random(time.time_ns())
SEQ = [int(time.time()) % 1_000_000 * 10]


LT_RULES = [
    ("5710", "sshd: Attempt to login using a non-existent user", 5, ["authentication_failed"]),
    ("5503", "PAM: User login failed.", 5, ["authentication_failed"]),
    ("92057", "Powershell process spawned with encoded command", 12, ["windows", "powershell"]),
    ("60106", "Windows logon success: possible lateral movement", 9, ["windows", "authentication_success"]),
    ("31103", "SQL injection attempt", 7, ["web", "attack"]),
    ("87105", "VirusTotal: malicious file detected", 12, ["virustotal"]),
    ("550", "Integrity checksum changed", 7, ["ossec", "syscheck"]),
    ("18152", "Multiple Windows logon failures", 10, ["windows", "authentication_failures"]),
]


_T_BASE = None
TSEQ: dict = {}


def _lt_time(seq: int) -> str:
    """SPACING=1: event time advances 1/150 s per event (the gate sends 150 eps in real time); otherwise now() as before."""
    from datetime import datetime, timedelta

    global _T_BASE
    if os.environ.get("SPACING") == "1":
        if _T_BASE is None:
            _T_BASE = datetime.now(UTC) - timedelta(hours=2)
        return (_T_BASE + timedelta(seconds=seq / float(os.environ.get("SPACING_EPS", "50")))).strftime(
            "%Y-%m-%dT%H:%M:%S.%f"
        )[:-3] + "+0000"
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def loadtest_stream(tenant: str, n: int) -> list[dict]:
    """scripts/loadtest/triagepilot.js wazuhEvent(): unique id, one of 8 rules, host lt-host-0..399, agent 100-499, srcip 203.0.113.0-249, srcuser user0-49."""
    out = []
    for i in range(n):
        SEQ[0] += 1
        TSEQ[tenant] = TSEQ.get(tenant, 0) + 1
        rid, desc, level, groups = rng.choice(LT_RULES)
        out.append(
            {
                "timestamp": _lt_time(TSEQ[tenant]),
                "id": f"lt-{SEQ[0]}-{rng.random()}",
                "rule": {"level": level, "id": rid, "description": desc, "groups": groups},
                "agent": {
                    "id": str(100 + rng.randrange(400)),
                    "name": f"lt-host-{rng.randrange(400)}",
                    "ip": f"10.20.{rng.randrange(250)}.{rng.randrange(250)}",
                },
                "data": {"srcip": f"203.0.113.{rng.randrange(250)}", "srcuser": f"user{rng.randrange(50)}"},
                "full_log": f"load-test event {i} {desc}",
            }
        )
    return out


def stream(tenant: str, source: str, n: int) -> list[dict]:
    return loadtest_stream(tenant, n)


# ------------------------------------------------------------------ statement accounting
STATS = collections.defaultdict(lambda: [0, 0.0])
ROWS = collections.defaultdict(int)
TOTAL = [0, 0.0]
_t0 = {}


def _shape(sql: str) -> str:
    s = re.sub(r"\s+", " ", sql.strip())
    s = re.sub(r"\(%\(\w+\)s(, ?%\(\w+\)s)*\)", "(...)", s)
    s = re.sub(r"IN \([^)]*\)", "IN (...)", s)
    s = re.sub(r"VALUES (\([^)]*\)(, )?)+", "VALUES (...)", s)
    return s[:150]


def _before(conn, cursor, statement, parameters, context, executemany):
    _t0[id(cursor)] = time.perf_counter()


def _after(conn, cursor, statement, parameters, context, executemany):
    dt = time.perf_counter() - _t0.pop(id(cursor), time.perf_counter())
    key = _shape(statement)
    STATS[key][0] += 1
    STATS[key][1] += dt
    ROWS[key] += max(0, getattr(cursor, "rowcount", 0) or 0)
    TOTAL[0] += 1
    TOTAL[1] += dt


engine = get_engine()
event.listen(engine, "before_cursor_execute", _before)
event.listen(engine, "after_cursor_execute", _after)


BATCHES = [0]
_orig_tx = intake.IntakeConsumer._transaction


def _count_tx(self, tenant_id, msgs, *a, **k):
    BATCHES[0] += 1
    c0, w0 = time.process_time(), time.perf_counter()
    try:
        return _orig_tx(self, tenant_id, msgs, *a, **k)
    finally:
        CHUNKS.append((len(msgs), time.process_time() - c0, time.perf_counter() - w0, self.chunk))


intake.IntakeConsumer._transaction = _count_tx


def alert_count(tenant: str) -> int:
    from sqlalchemy import func, select

    from triagepilot_api.db.models import AlertRow

    with tenant_session(tenant, read_only=True) as db:
        return db.execute(
            select(func.count()).select_from(AlertRow).where(AlertRow.tenant_id == tenant)
        ).scalar_one()


def accept(q, tenant: str, source: str, docs: list[dict]) -> float:
    t = time.perf_counter()
    with tenant_session(tenant) as db:
        _, msgs = intake.accept_batch(
            db,
            tenant_id=tenant,
            actor="usr_prof",
            source=source,
            events=docs,
            ingest_key=None,
            correlation_id="corr_prof",
            source_ip=None,
            ids=IdFactory(),
        )
    for m in msgs:
        q.publish(m)
    return time.perf_counter() - t


CONSUMER = None


def run(n_total: int, label: str):
    q = InProcessQueue()
    SRC = os.environ.get("SOURCES", "wazuh").split(",")
    per = n_total // (2 * len(SRC))  # tenants x sources
    batches = [(t, s, stream(t, s, per)) for t in TENANTS for s in SRC]
    STATS.clear()
    ROWS.clear()
    TOTAL[0], TOTAL[1] = 0, 0.0
    c0, w0 = time.process_time(), time.perf_counter()
    for t, s, docs in batches:
        for i in range(0, len(docs), 100):
            accept(q, t, s, docs[i : i + 100])
    acc_cpu, acc_wall, acc_stmts, acc_db = (
        time.process_time() - c0,
        time.perf_counter() - w0,
        TOTAL[0],
        TOTAL[1],
    )
    acc_stats = dict(STATS)
    STATS.clear()
    TOTAL[0], TOTAL[1] = 0, 0.0
    alerts_before = sum(alert_count(t) for t in TENANTS)
    global CONSUMER
    if CONSUMER is None:
        CONSUMER = intake.IntakeConsumer(q, batch=BATCH, wait_s=0.0)
    CONSUMER.q = q
    consumer = CONSUMER
    PH.clear()
    CHUNKS.clear()
    HUB.update(none=0, empty=0, tech=0)
    prof = cProfile.Profile() if USE_PROFILE else None
    BATCHES[0] = 0
    c1, w1 = time.process_time(), time.perf_counter()
    if prof:
        prof.enable()
    handled = consumer.drain()
    if prof:
        prof.disable()
        prof.dump_stats(os.environ.get("PROF_OUT", "prof_out") + ".prof")
    cons_cpu, cons_wall = time.process_time() - c1, time.perf_counter() - w1
    if _ir is not None and os.environ.get("IDLE_TICKS", "1") == "1":
        t_idle = time.monotonic()
        while time.monotonic() - t_idle < 15:
            consumer.run_once(timeout=0.0)  # nothing queued: the consumer's idle tick (drains what is due)
            if all(_ir.check(t).backlog == 0 for t in TENANTS):
                break
            time.sleep(0.2)
    n = handled
    print(f"\n=== {label}: {n_total} events, {handled} consumed")
    print(
        f"ACCEPT  : {acc_wall / n_total * 1000:6.1f} ms wall/event, {acc_cpu / n_total * 1000:6.1f} ms CPU/event, {acc_stmts / n_total:5.2f} statements/event, DB time {acc_db / acc_wall * 100:4.0f}% of wall"
    )
    new_alerts = sum(alert_count(t) for t in TENANTS) - alerts_before
    print(
        f"NEWALERT: {new_alerts} new alerts for {handled} events = {new_alerts / max(handled, 1):.2f} per event"
    )
    print(
        f"BATCHES : {BATCHES[0]} transactions, {TOTAL[0] / max(BATCHES[0], 1):.1f} statements/transaction, {n / max(BATCHES[0], 1):.1f} events/transaction"
    )
    print(
        f"CONSUME : {cons_wall / max(n, 1) * 1000:6.1f} ms wall/event ({max(n, 1) / cons_wall:5.1f} eps), {cons_cpu / max(n, 1) * 1000:6.1f} ms CPU/event, {TOTAL[0] / max(n, 1):5.2f} statements/event, DB time {TOTAL[1] / cons_wall * 100:4.0f}% of wall"
    )
    if prof:
        st = pstats.Stats(prof).stats
        want = {
            "refresh_incidents": "incidents.py",
            "_components": "incidents.py",
            "correlate_batch": "pipeline.py",
            "finalize_alerts": "pipeline.py",
            "process_raw": "pipeline.py",
            "insert_ignore": "pipeline.py",
            "score_alert": "pipeline.py",
            "preload_batch": "pipeline.py",
            "finish_batch": "pipeline.py",
            "resolve": "tenant_policy.py",
            "prepare_raw": "pipeline.py",
            "chain_pending": "audit.py",
            "take_tenant_turn": "ingest_service.py",
            "_transaction": "intake.py",
        }
        tot = next(v[3] for k, v in st.items() if k[2] == "_transaction" and k[0].endswith("intake.py"))
        rows = sorted(
            ((v[3] / tot * 100, k[2]) for k, v in st.items() if k[2] in want and k[0].endswith(want[k[2]])),
            reverse=True,
        )
        print("SHARES  : " + ", ".join(f"{n} {p:.0f}%" for p, n in rows))
    if os.environ.get("SHAPES_PROF") and prof:
        for sql, (cnt, tot) in sorted(STATS.items(), key=lambda kv: -kv[1][1])[:16]:
            print(f"SHAPE {cnt:6d} calls {tot * 1000:8.0f} ms {ROWS[sql]:8d} rows  {sql[:130]}")
    if QUIET:
        return
    top = sorted(STATS.items(), key=lambda kv: -kv[1][1])[:14]
    print("consumer statements by total time (count, ms total, per event):")
    for sql, (cnt, tot) in top:
        print(f"  {cnt:6d} {tot * 1000:8.0f} ms {tot / max(n, 1) * 1000:6.2f} ms/ev  {sql}")
    print("accept statements by total time:")
    for sql, (cnt, tot) in sorted(acc_stats.items(), key=lambda kv: -kv[1][1])[:5]:
        print(f"  {cnt:6d} {tot * 1000:8.0f} ms  {sql}")
    if prof:
        s = io.StringIO()
        ps = pstats.Stats(prof, stream=s).sort_stats("tottime")
        ps.print_stats(45)
        print(s.getvalue()[:9000])
        s = io.StringIO()
        pstats.Stats(prof, stream=s).sort_stats("cumulative").print_stats(r"(triagepilot_api|tp_)", 40)
        print(s.getvalue()[:9000])


if __name__ == "__main__":
    import contextlib

    prof_flag = USE_PROFILE
    USE_PROFILE = False
    with contextlib.redirect_stdout(io.StringIO()):
        run(
            int(os.environ.get("WARM", "80")), "warm-up"
        )  # cold caches, first connections, first alert/incident rows
    USE_PROFILE = prof_flag
    if os.environ.get("CURVE"):
        from sqlalchemy import text

        steps, size, prof_at = (
            int(os.environ["CURVE"]),
            int(os.environ.get("CURVE_STEP", "1000")),
            {int(x) for x in os.environ.get("PROFILE_STEPS", "").split(",") if x},
        )
        for k in range(1, steps + 1):
            if os.environ.get("ALT_EVERY"):
                _c = (
                    int(os.environ["ALT_CHUNK"])
                    if k % int(os.environ["ALT_EVERY"]) == 0
                    else int(os.environ["BASE_CHUNK"])
                )
                CONSUMER.chunk_max = CONSUMER.chunk_min = CONSUMER.chunk = _c
            if os.environ.get("LRU_TOGGLE"):
                import functools as _ft

                from triagepilot.correlation import rules as _rules

                if not hasattr(_rules, "_orig_is_public_ip"):
                    _rules._orig_is_public_ip = getattr(
                        _rules.is_public_ip, "__wrapped__", _rules.is_public_ip
                    )  # the uncached function, whether or not the tree caches it
                    _rules._cached_is_public_ip = _ft.lru_cache(maxsize=65536)(_rules._orig_is_public_ip)
                _rules.is_public_ip = _rules._cached_is_public_ip if k % 2 == 0 else _rules._orig_is_public_ip
                print(f"VARIANT step {k}: is_public_ip {'cached' if k % 2 == 0 else 'original'}", flush=True)
            if os.environ.get("PROF_OUT_BASE"):
                os.environ["PROF_OUT"] = os.environ["PROF_OUT_BASE"] + f"_{k}"
            if os.environ.get("CHUNK_CYCLE"):
                _cyc = [int(x) for x in os.environ["CHUNK_CYCLE"].split(",")]
                _c = _cyc[k % len(_cyc)]
                CONSUMER.chunk_max = CONSUMER.chunk_min = CONSUMER.chunk = _c
                print(f"VARIANT step {k}: chunk {_c}", flush=True)
            USE_PROFILE = k in prof_at
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                run(size, f"step {k}")
            keep = [
                ln
                for ln in buf.getvalue().splitlines()
                if ln.startswith(("CONSUME", "NEWALERT", "SHARES", "BATCHES", "SHAPE"))
            ]
            sizes_ = sorted(c[0] for c in CHUNKS)
            held_ = sorted(c[2] for c in CHUNKS)
            if sizes_:
                pct = lambda arr, p: arr[min(len(arr) - 1, int(len(arr) * p))]  # noqa: E731
                print(
                    f"   CHUNKS n={len(sizes_)} size min/p10/p50/p90/max {sizes_[0]}/{pct(sizes_, 0.1)}/{pct(sizes_, 0.5)}/{pct(sizes_, 0.9)}/{sizes_[-1]}  turn_wall_s p50/p95/max {pct(held_, 0.5):.2f}/{pct(held_, 0.95):.2f}/{held_[-1]:.2f}  consumer.chunk_end {CONSUMER.chunk}",
                    flush=True,
                )
            if _ir is not None:
                dw = sorted(w for w, _n in DRAINS)
                lg = sorted(v for _l, v in LAGS)
                pc = lambda arr, p: arr[min(len(arr) - 1, int(len(arr) * p))] if arr else 0.0  # noqa: E731
                gv = lambda name, lab=None: _mt.REGISTRY.get_sample_value(name, lab or {}) or 0  # noqa: E731
                print(
                    f"   DRAIN turns n={len(dw)} seeds={sum(n for _w, n in DRAINS)} wall_s p50/p95/max {pc(dw, 0.5):.2f}/{pc(dw, 0.95):.2f}/{(dw[-1] if dw else 0):.2f} total {sum(dw):.2f}s | LAG n={len(lg)} p50/p95/max "
                    f"{pc(lg, 0.5):.1f}/{pc(lg, 0.95):.1f}/{(lg[-1] if lg else 0):.1f}s | cum seeds immediate {gv('tp_incident_refresh_seeds_total', {'path': 'immediate'}):.0f} deferred {gv('tp_incident_refresh_seeds_total', {'path': 'deferred'}):.0f} "
                    f"backpressure {gv('tp_incident_refresh_backpressure_total'):.0f} drained {gv('tp_incident_refresh_total', {'result': 'drained'}):.0f} failed {gv('tp_incident_refresh_total', {'result': 'failed'}):.0f} "
                    f"quarantined {gv('tp_incident_refresh_total', {'result': 'quarantined'}):.0f} backlog {gv('tp_incident_refresh_backlog'):.0f}",
                    flush=True,
                )
                for lane in ("immediate", "ordinary", "routine"):
                    lv = sorted(v for l_, v in LAGS if l_ == lane)
                    print(
                        f"   LANE {lane} n={len(lv)} p50 {pc(lv, 0.5):.1f} p95 {pc(lv, 0.95):.1f} max {(lv[-1] if lv else 0):.1f}",
                        flush=True,
                    )
                DRAINS.clear()
                LAGS.clear()
            if int(os.environ.get("AUDIT_WRITERS", "0")) > 0:
                ok = sorted(v for k_, v in AW_LAT if k_ == "ok")
                pc2 = lambda arr, p: arr[min(len(arr) - 1, int(len(arr) * p))] if arr else 0.0  # noqa: E731
                errs = [v for k_, v in AW_LAT if k_ != "ok"]
                print(
                    f"   AUDITW writers tx n={len(ok)} errors {len(errs)} latency_s p50/p95/max {pc2(ok, 0.5):.3f}/{pc2(ok, 0.95):.3f}/{(ok[-1] if ok else 0):.3f}",
                    flush=True,
                )
                for who, arr in AW_WAIT.items():
                    s_ = sorted(arr)
                    print(
                        f"   AUDITW head-lock wait {who}: n={len(s_)} sum {sum(s_):.2f}s p50/p95/max {pc2(s_, 0.5):.3f}/{pc2(s_, 0.95):.3f}/{(s_[-1] if s_ else 0):.3f}",
                        flush=True,
                    )
                AW_LAT.clear()
                for arr in AW_WAIT.values():
                    arr.clear()
            _ev = max(1, sum(c[0] for c in CHUNKS))
            print(
                "   PHASE ms/event (cpu, inclusive; calls): "
                + "  ".join(f"{k} {v[1] / _ev * 1000:.2f} ({v[0]})" for k, v in sorted(PH.items())),
                flush=True,
            )
            print(
                f"   HUB sources(): not-a-hub {HUB['none']}  hub->routine(no links) {HUB['empty']}  hub->technique holders {HUB['tech']}",
                flush=True,
            )
            with tenant_session(TENANTS[0], read_only=True) as db:
                al, inc, lk = (
                    db.execute(
                        text(f"select count(*) from {t} where tenant_id = :t"), {"t": TENANTS[0]}
                    ).scalar_one()
                    for t in ("alerts", "incidents", "alert_links")
                )
            with tenant_session(TENANTS[0], read_only=True) as db:
                pairs = db.execute(
                    text(
                        "select alert_id, other_alert_id from alert_links where tenant_id = :t and unlinked_at is null"
                    ),
                    {"t": TENANTS[0]},
                ).all()
            par = {}

            def find(x, par=par):
                par.setdefault(x, x)
                while par[x] != x:
                    par[x] = par[par[x]]
                    x = par[x]
                return x

            for a_, b_ in pairs:
                par[find(a_)] = find(b_)
            sizes = collections.Counter(find(x) for x in list(par))
            largest = max(sizes.values(), default=0)
            over200 = sum(v for v in sizes.values() if v > 200)
            try:
                from triagepilot_api.core.metrics import REGISTRY

                cap = {
                    n: REGISTRY.get_sample_value("tp_correlation_fanout_capped_total", {"entity_type": n})
                    or 0
                    for n in ("host", "user", "ip")
                }
                cap.update(
                    {
                        "size_" + n: REGISTRY.get_sample_value(
                            "tp_correlation_size_capped_total", {"reason": n}
                        )
                        or 0
                        for n in ("soft", "hard")
                    }
                )
                cap.update(
                    {
                        "facts_" + n: REGISTRY.get_sample_value("tp_correlation_facts_total", {"result": n})
                        or 0
                        for n in ("hit", "parsed")
                    }
                )
                cap.update(
                    {
                        "probe_" + n: REGISTRY.get_sample_value(
                            "tp_correlation_hub_probe_total", {"result": n}
                        )
                        or 0
                        for n in ("hub", "rows")
                    }
                )
            except Exception as exc:  # noqa: BLE001
                cap = {"error": str(exc)[:60]}
            print(
                f"STEP {k} cum_events {k * size}{' (cProfile)' if USE_PROFILE else ''} tenant0: alerts {al} incidents {inc} alert_links {lk} largest_component {largest} alerts_in_comps_over_200 {over200} capped {cap}",
                flush=True,
            )
            for ln in keep:
                print("   " + ln, flush=True)
            with tenant_session(TENANTS[0], read_only=True) as db:
                tq = db.execute(
                    text(
                        "select count(*) filter (where attack_techniques::text not in ('[]','null')), count(*) from alerts where tenant_id = :t"
                    ),
                    {"t": TENANTS[0]},
                ).one()
            print(f"   alerts with techniques: {tq[0]} of {tq[1]}", flush=True)
        sys.exit(0)
    run(N, "measured" + (" (cProfile)" if USE_PROFILE else ""))
