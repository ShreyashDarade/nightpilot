"""Replay equivalence for incident building: the acceptance gate for any change to `refresh_incidents`, `correlate_batch` or the incident signature.

The SAME deterministic event stream goes through two source trees (a baseline checkout and the working tree), each in a fresh database, through the real intake path (accept ->
queue -> IntakeConsumer: normalize, fingerprint, score, correlate, build incidents, page, notify). After every chunk each run writes a CANONICAL snapshot (ids replaced by what the
data says, not by random ids): alerts, links, incidents (members, entities, edges, scores, score detail), pages, notification and audit counts. The comparator then reports the first
chunk and field where the two differ. It also records phase timings and statement counts per tree, so a gain is measured, not estimated.

    python AI/evals/incident_equivalence.py run --baseline-ref d1311dc --stream gate --events 3000        # baseline worktree vs this tree
    python AI/evals/incident_equivalence.py record --out a.jsonl --stream chains_in_noise --events 2000   # in the tree you want to record (cwd = its root)
    python AI/evals/incident_equivalence.py compare a.jsonl b.jsonl

Streams: `gate` (the load generator: percolates into a giant component without the bound), `repeat_heavy` (few alerts, many repeat occurrences that carry new IPs: the fp2 shape),
`chains_in_noise` (gate noise plus four-stage chains, so the chain scorer, paging and notifications run). Both trees must chunk intake the same way (this harness pins the write
chunk to the stream chunk through TP_INTAKE_WRITE_*), so a baseline older than the write-chunking commit is not comparable.

IGNORED on purpose (they differ between any two runs): ids, created/updated/computed timestamps, score_history timestamps, `ingest.processed` audit rows (per batch). Entity LISTS
compare as sets unless --strict-order. Everything else compares exactly (floats rounded to 6 places).
The recorder runs inside the tree under test, so this file must not import anything from the repo at module level.

DEFERRED INCIDENT REFRESH (`--refresh drained|lagged`, the candidate only; the baseline is inline). The candidate's refresher is stepped by `--drain-hook pkg.mod:callable`.
 a. alerts and links (what the write turn still writes) are exact at EVERY chunk;
 b. at a drained boundary (every chunk when `drained`, the final chunk always): incidents, pages, notifications and audit are exact, except two collapse-tolerant history fields: an
    incident's `score_history` (the candidate's scores are a subsequence of the baseline's and end on the same score) and the `incident.update` audit count (<= the baseline's);
    merged / closed rows keep the `--dead-rows fresher` opt-in; `--dead-rows lagged` (lagged only, opt-in) additionally lets a merged / closed row of the FINAL chunk hold other members than the
    baseline's, because it froze at a later drain (see _relax_dead_membership);
 c. `lagged` mid-stream chunks: each candidate incident equals the baseline's state of the SAME incident (same member set) at some chunk m <= n (with `--presentation fresher`: or is ahead of it
    on entities / last_seen / first_seen only), m never going back; it may be missing
    (not refreshed yet), never ahead and never an invented state. Merged / closed candidate rows are EXEMPT from this match (which row survives a merge depends on creation times, which
    differ across drains: an intended consequence of deferral); open incidents stay strict and the final drained chunk stays exact; pages, notifications and `incident.*` / `page.*` audit counts are subsets of the baseline's;
 d. page latency: each baseline page must appear in the candidate's snapshots no more than `--lag-chunks` chunks later (0 when drained); a page the candidate never creates is a difference."""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import zlib
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()


def _tree_paths(tree) -> list[str]:
    """sys.path entries of a source tree: the tree, AI/ (home of `evals`) and every workspace member, in the current layout
    (Backend/, AI/, Connectors-MCP/, Security/) or the old one (apps/, packages/, services/) so a baseline checkout still loads."""
    t = Path(tree)
    out = [str(t), str(t / "AI")]
    for group in ("Backend", "AI", "Connectors-MCP", "Security", "apps", "packages", "services"):
        base = t / group
        if base.is_dir():
            out += sorted(str(p) for p in base.iterdir() if p.is_dir() and p.name != "evals" and (p / "pyproject.toml").is_file())
    return out


T_START = datetime(2026, 10, 28, 6, 0, tzinfo=UTC)
TENANTS = ("tnt_acme", "tnt_globex")
STREAMS = ("gate", "repeat_heavy", "chains_in_noise")
_GATE_RULES = [("5710", "sshd: Attempt to login using a non-existent user", 5, ["authentication_failed"]), ("5503", "PAM: User login failed.", 5, ["authentication_failed"]),
               ("92057", "Powershell process spawned with encoded command", 12, ["windows", "powershell"]), ("60106", "Windows logon success: possible lateral movement", 9, ["windows", "authentication_success"]),
               ("31103", "SQL injection attempt", 7, ["web", "attack"]), ("87105", "VirusTotal: malicious file detected", 12, ["virustotal"]),
               ("550", "Integrity checksum changed", 7, ["ossec", "syscheck"]), ("18152", "Multiple Windows logon failures", 10, ["windows", "authentication_failures"])]
_CHAIN = [("90001", "Phishing link clicked from a mail", 10, ["web"], ["T1566.002"]), ("90002", "Successful sign-in from a new location", 9, ["windows", "authentication_success"], ["T1078"]),
          ("90003", "Encoded PowerShell download cradle", 12, ["windows", "powershell"], ["T1059.001"]), ("90004", "Remote service creation over an admin share", 12, ["windows"], ["T1021.002"])]


# ------------------------------------------------------------------------------------------------------------- the streams (pure Python)


def _doc(i: int, t: datetime, rule: tuple, host: str, user: str, ip: str, mitre: list[str] | None = None) -> dict[str, Any]:
    rid, desc, level, groups = rule[:4]
    r: dict[str, Any] = {"level": level, "id": rid, "description": desc, "groups": groups}
    if mitre:
        r["mitre"] = {"id": mitre}
    agent_ip = f"10.20.{zlib.crc32(host.encode()) % 250}.{i % 250}"  # (the gate's agents have their own address; one shared agent address would make every alert hold the same ip entity)
    return {"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000", "id": f"eq-{i}", "rule": r, "agent": {"id": str(100 + zlib.crc32(host.encode()) % 400), "name": host, "ip": agent_ip},
            "data": {"srcip": ip, "srcuser": user}, "full_log": f"{desc} {user} {ip} #{i}"}


def gen_stream(name: str, n: int, seed: int = 1, eps_per_tenant: float = 75.0) -> list[tuple[str, dict[str, Any]]]:
    """[(tenant, raw Wazuh doc)] in arrival order, event time advancing 1/eps per tenant."""
    assert name in STREAMS, name
    rng = random.Random(f"{name}:{seed}")
    out: list[tuple[str, dict[str, Any]]] = []
    chain_k = 0
    for i in range(n):
        tenant = TENANTS[i % 2]
        t = T_START + timedelta(seconds=(i // 2) / eps_per_tenant)
        if name == "repeat_heavy":
            rule = _GATE_RULES[rng.randrange(4)]
            doc = _doc(i, t, rule, f"rh-host-{rng.randrange(40)}", f"user{rng.randrange(20)}", f"203.0.113.{rng.randrange(60)}")
        else:
            doc = _doc(i, t, _GATE_RULES[rng.randrange(8)], f"lt-host-{rng.randrange(400)}", f"user{rng.randrange(50)}", f"203.0.113.{rng.randrange(250)}")
        out.append((tenant, doc))
        if name == "chains_in_noise" and i % 100 == 50:  # a four-stage chain on its own user and host, stages three minutes apart (each event is a separate alert)
            chain_k += 1
            for s, step in enumerate(_CHAIN):
                ts = t + timedelta(minutes=3 * s)
                out.append((tenant, _doc(n + chain_k * 10 + s, ts, step, f"ws-ch{chain_k}", f"victim{chain_k}", f"45.33.{chain_k // 250}.{chain_k % 250 + 1}", step[4])))
    return out


# ------------------------------------------------------------------------------------------------------------- recording (runs inside the tree under test)


def _deterministic_ids() -> None:
    """Counter ids per prefix (al_000..001) instead of random ULIDs. The pipeline walks a chunk's alerts in id order (`sorted(touched)`) and the size bound refuses links in that
    order, so with random ids two identical runs can build different incidents; with counters the order is the creation order, the same in every run. (`--random-ids` turns this
    off, to see the raw behaviour.)"""
    import triagepilot.telemetry  # noqa: PLC0415

    counters: Counter[str] = Counter()

    def new_id(prefix: str) -> str:
        counters[prefix] += 1
        return f"{prefix}_{counters[prefix]:026d}"

    def new_ids(prefix: str, n: int) -> list[str]:
        return [new_id(prefix) for _ in range(n)]

    originals = {triagepilot.telemetry.new_id: new_id, triagepilot.telemetry.new_ids: new_ids}
    for mod in list(sys.modules.values()):
        if (getattr(mod, "__name__", "") or "").startswith(("triagepilot_api", "tp_")):
            for attr, fn in list(vars(mod).items()):
                if callable(fn) and fn in originals:
                    setattr(mod, attr, originals[fn])


def _load_hook(spec: str | None) -> tuple[Any, Any]:  # noqa: ANN401
    """`--drain-hook builtin` (the candidate's `triagepilot_api.detection.incident_refresh`: `maybe_drain(tenant_id)` after each chunk like the consumer does, `drain(tenant_id, force=True)` to run
    to idle) or `--drain-hook package.module:callable` (a zero-argument callable that returns once the refresher has nothing pending, for every tenant; it serves both purposes).
    Returns (maybe, force): `maybe` is what the consumer would do after a chunk, `force` runs the refresher to idle."""
    import importlib  # noqa: PLC0415

    if spec == "builtin":
        ir = importlib.import_module("triagepilot_api.detection.incident_refresh")
        return (lambda: [ir.maybe_drain(t) for t in TENANTS]), (lambda: [ir.drain(t, force=True) for t in TENANTS])
    if not spec or ":" not in spec:
        raise SystemExit("--refresh drained|lagged needs --drain-hook builtin, or package.module:callable (a zero-argument callable that runs the incident refresher to idle)")
    mod, attr = spec.split(":", 1)
    fn = getattr(importlib.import_module(mod), attr)
    return fn, fn


def record(args: argparse.Namespace) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="tp-equiv-"))
    os.environ.update({"TP_ENV": "test", "TP_DATABASE_URL": args.database_url or f"sqlite:///{(tmp / 'eq.db').as_posix()}", "TP_BLOB_DIR": str(tmp / "blobs"),
                       "TP_JWT_SECRET": "equiv-jwt-secret-0123456789abcdef0123456789", "TP_RUN_TOKEN_SECRET": "equiv-run-secret-0123456789abcdef0123456789",
                       "TP_SECRETS_KEY": "equiv-secrets-key-0123456789abcdef0123456789", "TP_SCHEDULER_ENABLED": "false", "TP_LOGIN_RATE_LIMIT_PER_MIN": "100000",
                       "TP_INTAKE_WRITE_CHUNK": str(args.chunk), "TP_INTAKE_WRITE_CHUNK_MIN": str(args.chunk), "TP_INTAKE_WRITE_TARGET_S": "100000",
                       "TP_INCIDENT_REFRESH": "inline" if args.refresh == "inline" else "deferred"})
    root = Path.cwd()
    sys.path[:0] = _tree_paths(root)
    from sqlalchemy import event, select  # noqa: PLC0415

    # phase timers go in BEFORE intake binds the functions by name
    phases: dict[str, list[float]] = {}

    def timed(label: str, fn: Any) -> Any:  # noqa: ANN401
        def wrapper(*a: Any, **k: Any) -> Any:  # noqa: ANN401
            t0 = time.process_time()
            try:
                return fn(*a, **k)
            finally:
                rec = phases.setdefault(label, [0, 0.0])
                rec[0] += 1
                rec[1] += time.process_time() - t0
        wrapper.__name__ = getattr(fn, "__name__", label)
        return wrapper

    from triagepilot_api.detection import incidents  # noqa: PLC0415
    from triagepilot_api.intake import pipeline  # noqa: PLC0415

    for mod, names in ((incidents, ("refresh_incidents", "_components", "_member_event_ids", "_signature", "_score_incident", "_load_events", "open_member_sets")),
                       (pipeline, ("correlate_batch", "finalize_alerts", "score_alert", "process_raw", "finish_batch", "preload_batch"))):
        for nme in names:
            fn = getattr(mod, nme, None)
            if fn is not None:
                setattr(mod, nme, timed(f"{mod.__name__.rsplit('.', 1)[-1]}.{nme}", fn))
    from triagepilot.ingestion import InProcessQueue  # noqa: PLC0415
    from triagepilot_api.db import models as M  # noqa: PLC0415
    from triagepilot_api.db.base import get_engine, tenant_session  # noqa: PLC0415
    from triagepilot_api.intake import async_intake as intake  # noqa: PLC0415
    from triagepilot_api.intake.pipeline import IdFactory  # noqa: PLC0415
    from triagepilot_api.seed.demo_tenants import seed  # noqa: PLC0415

    if not args.random_ids:
        _deterministic_ids()
    if not args.database_url or args.database_url.startswith("sqlite"):
        seed(anchor=datetime(2026, 10, 28, 12, 0, tzinfo=UTC), reset=True, history=False)
    # (a Postgres database is used as given: it must be migrated and seeded already (seed(history=False)); `audit_events` is append-only there, so it cannot be reset)
    stmts = [0]
    event.listen(get_engine(), "before_cursor_execute", lambda *a: stmts.__setitem__(0, stmts[0] + 1))
    stream = gen_stream(args.stream, args.events, args.seed)
    q = InProcessQueue()
    consumer = intake.IntakeConsumer(q, batch=max(args.chunk * 2, 2), wait_s=0.0)
    maybe_drain, force_drain = _load_hook(args.drain_hook) if args.refresh != "inline" else (None, None)
    out = open(args.out, "w", encoding="utf-8")
    wall0, cpu0 = time.perf_counter(), time.process_time()
    consumed = 0
    for ci, start in enumerate(range(0, len(stream), args.chunk * 2)):
        per: dict[str, list[dict[str, Any]]] = {}
        for tenant, doc in stream[start:start + args.chunk * 2]:
            per.setdefault(tenant, []).append(doc)
        for tenant, docs in per.items():
            with tenant_session(tenant) as db:
                _, msgs = intake.accept_batch(db, tenant_id=tenant, actor="usr_equiv", source="wazuh", events=docs, ingest_key=None, correlation_id="corr_equiv", source_ip=None, ids=IdFactory())
            for m in msgs:
                q.publish(m)
        consumed += consumer.drain()
        if maybe_drain is not None:
            if args.refresh == "drained" or start + args.chunk * 2 >= len(stream):
                force_drain()  # drained: the refresher is run to idle at every chunk boundary; lagged: only before the FINAL snapshot
            else:
                maybe_drain()  # lagged mid-stream: what the consumer does after a chunk (a drain only when something is due), so the lag is the design's own
        out.write(json.dumps({"chunk": ci, "consumed": consumed, "snapshot": snapshot(tenant_session, select, M)}, sort_keys=True, default=str) + "\n")
    out.write(json.dumps({"metrics": {"events": consumed, "statements": stmts[0], "wall_s": round(time.perf_counter() - wall0, 3), "cpu_s": round(time.process_time() - cpu0, 3),
                                      "phases": {k: {"calls": int(v[0]), "cpu_s": round(v[1], 4)} for k, v in sorted(phases.items())}, "stream": args.stream, "chunk": args.chunk}}) + "\n")
    out.close()
    return 0


def _iso(x: Any) -> str | None:  # noqa: ANN401
    return None if x is None else x.astimezone(UTC).isoformat() if hasattr(x, "astimezone") else str(x)


_ID = re.compile(r"(?<![A-Za-z0-9])[a-z]{2,4}_[0-9A-Z]{20,}(?![A-Za-z0-9])")  # the random ids (al_01M66T..., inc_..., ev_...)


def _canon_str(s: str | None, idmap: dict[str, str]) -> str | None:
    """A string with every KNOWN id in it (whole, or embedded like `alert_priority:al_01M66...`) replaced by its stable key."""
    if s is None:
        return None
    if s in idmap:
        return idmap[s]
    return _ID.sub(lambda m: idmap.get(m.group(0)) or m.group(0).split("_", 1)[0] + "_<id>", s)  # an id no row owns (a stale incident_id in a score) is noise: it never carries meaning


def _canon_value(v: Any, idmap: dict[str, str]) -> Any:  # noqa: ANN401
    """Replace every known alert / event / incident id in any string by its stable key, drop computed_at, round floats."""
    if isinstance(v, dict):
        return {k: _canon_value(x, idmap) for k, x in v.items() if k not in {"computed_at", "at", "recorded_at"}}
    if isinstance(v, list):
        return [_canon_value(x, idmap) for x in v]
    if isinstance(v, float):
        return round(v, 6)
    if isinstance(v, str):
        return _canon_str(v, idmap)
    return v


def _canon_edge(e: dict[str, Any], idmap: dict[str, str]) -> Any:  # noqa: ANN401
    """An edge's from/to side is the alert of the pair that the chunk processed first, and a chunk processes its alerts in random-id order: the pair is the fact, not the side."""
    c = _canon_value(e, idmap)
    if isinstance(c, dict) and "from_alert_id" in c and "to_alert_id" in c:
        c["from_alert_id"], c["to_alert_id"] = sorted((c["from_alert_id"], c["to_alert_id"]))
    return c


def snapshot(tenant_session: Any, select: Any, M: Any) -> dict[str, Any]:  # noqa: ANN401
    snap: dict[str, Any] = {}
    for tenant in TENANTS:
        with tenant_session(tenant, read_only=True) as db:
            alerts = db.execute(select(M.AlertRow)).scalars().all()
            idmap = {a.id: f"al:{a.fingerprint}" for a in alerts}
            for eid, native, raw in db.execute(select(M.NormalizedEventRow.id, M.NormalizedEventRow.source_event_id, M.NormalizedEventRow.raw_event_id)):
                idmap[eid] = f"ev:{native or raw}"
            incs = db.execute(select(M.IncidentRow)).scalars().all()
            for i in incs:
                idmap[i.id] = "inc:" + "|".join(sorted(idmap.get(a, a) for a in i.alert_ids))[:200]
            links = db.execute(select(M.AlertLinkRow)).scalars().all()
            pages = db.execute(select(M.PageRow)).scalars().all()
            deliveries = db.execute(select(M.NotificationDeliveryRow.event)).scalars().all()
            audits = db.execute(select(M.AuditEventRow.action)).scalars().all()
        snap[tenant] = {
            "alerts": {idmap[a.id]: {"priority": a.priority, "risk_score": round(a.risk_score, 6), "status": a.status, "occurrence_count": a.occurrence_count, "first_seen": _iso(a.first_seen),
                                     "last_seen": _iso(a.last_seen), "entities": sorted(f"{e['kind']}:{e['value']}" for e in a.entities), "techniques": sorted(a.attack_techniques),
                                     "needs_review": a.needs_review} for a in alerts},
            "links": sorted(([sorted([idmap.get(x.alert_id, x.alert_id), idmap.get(x.other_alert_id, x.other_alert_id)]), x.rule_id, x.link_type, x.provenance, sorted(_canon_str(r, idmap) for r in x.reasons),
                              x.unlinked_at is not None] for x in links), key=lambda row: json.dumps(row, default=str)),
            "incidents": {idmap[i.id]: {
                "status": i.status, "merged_into": idmap.get(i.merged_into, i.merged_into), "title": _canon_str(i.title, idmap), "priority": i.priority, "score": round(i.score, 6), "stage_reached": i.stage_reached,
                "stages_seen": sorted(i.stages_seen), "alert_ids": sorted(idmap.get(a, a) for a in i.alert_ids), "entities": [f"{e['kind']}:{e['value']}" for e in i.entities],
                "edges": sorted(json.dumps(_canon_edge(e, idmap), sort_keys=True) for e in i.edges), "first_seen": _iso(i.first_seen), "last_seen": _iso(i.last_seen), "paged": i.paged,
                "forced_by_rule": _canon_str(i.forced_by_rule, idmap), "score_detail": _canon_value(i.score_detail, idmap),
                "score_history": [[round(h.get("score", 0.0), 6), _canon_str(h.get("reason"), idmap)] for h in i.score_history]} for i in incs},
            "pages": sorted(([idmap.get(p.incident_id, p.incident_id), p.priority] for p in pages), key=lambda row: json.dumps(row, default=str)),
            "notifications": dict(sorted(Counter(deliveries).items())),
            "audit": dict(sorted(Counter(a for a in audits if a != "ingest.processed").items())),
        }
    return snap


# ------------------------------------------------------------------------------------------------------------- comparing (pure Python)


def _normalise(snap: dict[str, Any], strict_order: bool) -> dict[str, Any]:
    out = json.loads(json.dumps(snap))
    if not strict_order:
        for t in out.values():
            for inc in t["incidents"].values():
                inc["entities"] = sorted(inc["entities"])
    return out


def diff(a: Any, b: Any, path: str = "", limit: int = 12) -> list[str]:  # noqa: ANN401
    """Field-level differences between two canonical snapshots (at most `limit`)."""
    out: list[str] = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if len(out) >= limit:
                break
            if k not in a:
                out.append(f"{path}/{k}: only in B")
            elif k not in b:
                out.append(f"{path}/{k}: only in A")
            else:
                out.extend(diff(a[k], b[k], f"{path}/{k}", limit - len(out)))
    elif isinstance(a, list) and isinstance(b, list) and a != b:
        if len(a) != len(b):
            out.append(f"{path}: length {len(a)} != {len(b)}")
        for i, (x, y) in enumerate(zip(a, b, strict=False)):
            if x != y and len(out) < limit:
                out.extend(diff(x, y, f"{path}[{i}]", limit - len(out)))
    elif a != b:
        out.append(f"{path}: {json.dumps(a, default=str)[:120]} != {json.dumps(b, default=str)[:120]}")
    return out[:limit]


def load(path: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    chunks, metrics = [], {}
    for ln in Path(path).read_text("utf-8").splitlines():
        row = json.loads(ln)
        if "metrics" in row:
            metrics = row["metrics"]
        else:
            chunks.append(row)
    return chunks, metrics


PRESENTATION_FIELDS = ("entities", "last_seen", "first_seen")  # what `--presentation fresher` may relax mid-stream, and in which direction (see _relax_presentation)


def _t(v: str | None) -> datetime | None:
    return None if v is None else datetime.fromisoformat(v)


def _relax_presentation(a: dict[str, Any], b: dict[str, Any], tally: Counter[str], *, only_dead: bool = False) -> None:
    """The `fresher` presentation rule, applied to one MID-STREAM chunk. For an incident present in both (same key = same member alerts) a candidate (B) that is AHEAD of the
    baseline (A) on a presentation field is accepted: its entities a superset of A's, its last_seen later, its first_seen earlier (it has seen more of the members' data sooner).
    The accepted fields of B are overwritten with A's so the exact comparison passes; a candidate that is BEHIND (staler) is left alone and so reported. Every other field
    (membership, scores, stages, edges, title, priority, paging, ...) still compares exactly, and the FINAL chunk is always compared exactly."""
    for tenant, ta in a.items():
        tb = b.get(tenant)
        if tb is None:
            continue
        for key, ia in ta["incidents"].items():
            ib = tb["incidents"].get(key)
            if ib is None or (only_dead and (ia["status"] == "open" or ib["status"] == "open")):
                continue
            if ia["entities"] != ib["entities"] and set(ia["entities"]) <= set(ib["entities"]):
                tally["entities"] += 1
                ib["entities"] = ia["entities"]
            la, lb = _t(ia["last_seen"]), _t(ib["last_seen"])
            if la is not None and lb is not None and lb > la:
                tally["last_seen"] += 1
                ib["last_seen"] = ia["last_seen"]
            fa, fb = _t(ia["first_seen"]), _t(ib["first_seen"])
            if fa is not None and fb is not None and fb < fa:
                tally["first_seen"] += 1
                ib["first_seen"] = ia["first_seen"]


def _relax_dead_membership(a: dict[str, Any], b: dict[str, Any], tally: Counter[str]) -> list[str]:
    """`--dead-rows lagged`, the FINAL chunk of a lagged candidate only. A merged / closed row is frozen at the moment its incident was merged or closed; under a deferred refresh that moment
    is a drain, not the ingest chunk, so the row can hold fewer (or other) member alerts than the inline baseline's (the later ones joined its survivor). Open incidents stay exact. Dead
    rows are taken out of the exact comparison and replaced by: no MORE dead rows per status in B than in A (a coalescing refresh never creates the transient incidents that were merged
    away at once inline, so B has fewer rows and fewer `incident.*` create / merge audit events, never more), and every alert a dead row names is still held by some OPEN incident of its own
    snapshot (nothing lost). Returns the problems of those checks; the dead rows are removed from both snapshots."""
    out: list[str] = []
    for tenant, ta in a.items():
        tb = b.get(tenant)
        if tb is None:
            continue
        counts: dict[str, Counter[str]] = {}
        for side, t in (("A", ta), ("B", tb)):
            held = {x for i in t["incidents"].values() if i["status"] == "open" for x in i["alert_ids"]}
            counts[side] = Counter(i["status"] for i in t["incidents"].values() if i["status"] != "open")
            for key in [k for k, i in t["incidents"].items() if i["status"] != "open"]:
                lost = [x for x in t["incidents"][key]["alert_ids"] if x not in held]
                if lost and t["incidents"][key]["status"] == "merged":
                    out.append(f"/{tenant}/incidents/{key[:40]}: a merged row of {side} names alert(s) {lost[:2]} that no open incident holds")
                tally["dead_membership"] += 1
                del t["incidents"][key]
        more = {s: n for s, n in counts["B"].items() if n > counts["A"][s]}
        if more:
            out.append(f"/{tenant}/incidents: the candidate has more dead rows per status than the baseline: {more} against {dict(counts['A'])}")
        for k in [k for k in ta["audit"] if k.startswith("incident.") and k != "incident.update"]:  # fewer transient incidents were ever created, so fewer create / merge events
            ua, ub = ta["audit"].pop(k), tb["audit"].pop(k, 0)
            if ub > ua:
                out.append(f"/{tenant}/audit/{k}: candidate {ub} > baseline {ua}")
        for k in [k for k in tb["audit"] if k.startswith("incident.") and k != "incident.update"]:
            if k not in ta["audit"]:
                out.append(f"/{tenant}/audit/{k}: candidate {tb['audit'].pop(k)} against baseline 0")
    return out


BOUNDED_AUDIT = ("incident.", "page.")  # audit actions the candidate may have FEWER of (a collapsed refresh writes fewer updates); every other action must match exactly


def _is_subsequence(small: list[Any], big: list[Any]) -> bool:
    it = iter(big)
    return all(any(x == y for y in it) for x in small)


def _history_scores(inc: dict[str, Any]) -> list[Any]:
    return [h[0] for h in inc.get("score_history", [])]


def _lag_history_ok(hc: list[Any], hb: list[Any]) -> bool:
    """Lagged mode: the candidate's history is a subsequence of the baseline's, except its CREATION score. An incident is created at the first refresh that sees its alerts; a deferred
    refresh coalesces the growth the inline one scored step by step, so the lagged incident can be created with a score (over more members) the baseline never held. Every later entry
    must still be a score the baseline held, in order (the final score is compared with the other fields)."""
    return _is_subsequence(hc[1:], hb)


def _drained_problems(xs: dict[str, Any], ys: dict[str, Any], lagged_history: bool = False) -> list[str]:
    """Rule b. A = baseline (xs), B = candidate (ys); both are modified. Everything exact except two collapse-tolerant history fields: an incident's `score_history` (the candidate's
    SCORES must be a subsequence of the baseline's, ending on the same score: several chunk-level rescorings collapse into one) and the `incident.update` audit count (<= baseline)."""
    out: list[str] = []
    for tenant, ta in xs.items():
        tb = ys.get(tenant)
        if tb is None:
            continue
        for key, ia in ta["incidents"].items():
            ib = tb["incidents"].get(key)
            if ib is None:
                continue
            ha, hb = _history_scores(ia), _history_scores(ib)
            if not (_lag_history_ok(hb, ha) if lagged_history else _is_subsequence(hb, ha)) or (ha and hb and ha[-1] != hb[-1]):
                out.append(f"/{tenant}/incidents/{key[:40]}/score_history: candidate scores {hb[-6:]} are not a subsequence of the baseline's {ha[-6:]} ending on the same score")
            ia.pop("score_history", None)
            ib.pop("score_history", None)
        ua, ub = ta["audit"].pop("incident.update", 0), tb["audit"].pop("incident.update", 0)
        if ub > ua:
            out.append(f"/{tenant}/audit/incident.update: candidate {ub} > baseline {ua}")
    return out + diff(xs, ys)


def _modulo_ahead(a: dict[str, Any], c: dict[str, Any]) -> dict[str, Any]:
    """The candidate state `c` with its presentation fields set to the baseline's `a` where the candidate is AHEAD (entities a superset, last_seen later, first_seen earlier): the `fresher`
    presentation rule, for matching a lagged candidate state against an earlier baseline state."""
    out = dict(c)
    if set(a["entities"]) <= set(c["entities"]):
        out["entities"] = a["entities"]
    la, lc, fa, fc = _t(a["last_seen"]), _t(c["last_seen"]), _t(a["first_seen"]), _t(c["first_seen"])
    if la is not None and lc is not None and lc >= la:
        out["last_seen"] = a["last_seen"]
    if fa is not None and fc is not None and fc <= fa:
        out["first_seen"] = a["first_seen"]
    return out


def _lagged_problems(n: int, base: list[dict[str, Any]], ys: dict[str, Any], last_m: dict[tuple[str, str], int], fresher: bool = False) -> list[str]:
    """Rule a and c (and the subset part of d) for a MID-STREAM chunk n of a lagged candidate: alerts and links exact; every candidate incident equals the baseline's state of the SAME
    incident at some chunk m <= n (m never going back for that incident), so it is never ahead and never an invented state; pages, notifications and audit are subsets."""
    out: list[str] = []
    xs = base[n]
    for tenant, tb in ys.items():
        ta = xs.get(tenant)
        if ta is None:
            out.append(f"/{tenant}: only in B")
            continue
        out += diff(ta["alerts"], tb["alerts"], f"/{tenant}/alerts", 4)
        out += diff(ta["links"], tb["links"], f"/{tenant}/links", 4)
        for key, ic in tb["incidents"].items():
            if ic["status"] != "open":
                continue  # a merged / closed row is exempt mid-stream: which row survives a merge depends on creation times, which differ across drains (an intended consequence of deferral)
            start = last_m.get((tenant, key), 0)
            seen_ever = False
            for m in range(0, n + 1):
                ib = base[m][tenant]["incidents"].get(key)
                if ib is None:
                    continue
                seen_ever = True
                if m < start:
                    continue
                cmp_c = _modulo_ahead(ib, ic) if fresher else ic
                if {k: v for k, v in ib.items() if k != "score_history"} == {k: v for k, v in cmp_c.items() if k != "score_history"} and _lag_history_ok(_history_scores(ic), _history_scores(ib)):  # (against the baseline's state at the matched chunk m: a key is a member set, and the incident grows out of it)
                    last_m[(tenant, key)] = m
                    break
            else:
                if not seen_ever:
                    out.append(f"/{tenant}/incidents/{key[:40]}: the candidate has an incident the baseline has not built by chunk {n} (ahead)")
                else:
                    now = ta["incidents"].get(key)
                    out.append(f"/{tenant}/incidents/{key[:40]}: matches no baseline state of that incident at chunks {start}..{n}" + (": " + "; ".join(diff(now, ic, "", 2)) if now else ""))
        pa, pb = Counter(json.dumps(x) for x in ta["pages"]), Counter(json.dumps(x) for x in tb["pages"])
        out += [f"/{tenant}/pages: candidate has {pb[k] - pa[k]} page(s) {k} the baseline does not have yet" for k in pb if pb[k] > pa[k]]
        out += [f"/{tenant}/notifications/{k}: candidate {v} > baseline {ta['notifications'].get(k, 0)}" for k, v in tb["notifications"].items() if v > ta["notifications"].get(k, 0)]
        for k in set(ta["audit"]) | set(tb["audit"]):
            ca_, cb_ = ta["audit"].get(k, 0), tb["audit"].get(k, 0)
            if (cb_ > ca_) if k.startswith(BOUNDED_AUDIT) else (cb_ != ca_):
                out.append(f"/{tenant}/audit/{k}: candidate {cb_} against baseline {ca_}")
    return out[:12]


def _page_lag(base: list[dict[str, Any]], cand: list[dict[str, Any]]) -> tuple[int, int, list[str]]:
    """Rule d: for every page the baseline creates, how many chunks later does the candidate's snapshot first hold it? (max lag, pages, pages the candidate never creates)"""
    first_a: dict[tuple[str, str], int] = {}
    first_b: dict[tuple[str, str], int] = {}
    for n, (xs, ys) in enumerate(zip(base, cand, strict=False)):
        for tenant in xs:
            for page in xs[tenant]["pages"]:
                first_a.setdefault((tenant, json.dumps(page)), n)
            for page in ys.get(tenant, {"pages": []})["pages"]:
                first_b.setdefault((tenant, json.dumps(page)), n)
    missing = [f"{k[0]} {k[1]}" for k in first_a if k not in first_b]
    lags = [first_b[k] - first_a[k] for k in first_a if k in first_b]
    return (max(lags, default=0), len(first_a), missing)


def _compare_refreshed(ca: list[dict[str, Any]], cb: list[dict[str, Any]], mode: str, strict_order: bool, presentation: str, dead_rows: str, lag_chunks: int,
                       tally: Counter[str], show_metrics: bool) -> list[str]:
    """A candidate whose incident refresh is deferred (`mode` drained or lagged), against an inline baseline. See the module docstring for the rules."""
    base = [_normalise(x["snapshot"], strict_order) for x in ca]
    cand = [_normalise(y["snapshot"], strict_order) for y in cb]
    last = min(len(base), len(cand)) - 1
    last_m: dict[tuple[str, str], int] = {}
    for n in range(last + 1):
        if ca[n]["consumed"] != cb[n]["consumed"]:
            return [f"first difference at chunk {n}: consumed {ca[n]['consumed']} != {cb[n]['consumed']}"]
        if mode == "lagged" and n < last:
            d = _lagged_problems(n, base, cand[n], last_m, fresher=presentation == "fresher")
        else:
            if presentation == "fresher" and n < last:
                _relax_presentation(base[n], cand[n], tally)
            elif dead_rows == "fresher" and n == last:
                _relax_presentation(base[n], cand[n], tally, only_dead=True)
            dead = _relax_dead_membership(base[n], cand[n], tally) if dead_rows == "lagged" and mode == "lagged" and n == last else []
            d = dead + _drained_problems(base[n], cand[n], lagged_history=mode == "lagged")
        if d:
            return [f"first difference at chunk {n} ({mode}{', final' if n == last else ''}): " + "; ".join(d[:12])]
    lag, pages, missing = _page_lag(base, cand)
    bound = lag_chunks if mode == "lagged" else 0
    if show_metrics:
        print(f"refresh={mode}: page latency, chunks after the baseline's: max {lag} over {pages} page(s) (bound {bound}); incident states matched mid-stream as lagged or exact")
    problems = [f"page latency: {len(missing)} page(s) never created by the candidate: {missing[:3]}"] if missing else []
    if lag > bound:
        problems.append(f"page latency: a page appeared {lag} chunk(s) after the baseline's, more than the bound {bound}")
    return problems


def compare_files(pa: str, pb: str, *, strict_order: bool = False, show_metrics: bool = True, presentation: str = "exact", dead_rows: str = "exact", refresh: str = "inline",
                  lag_chunks: int = 2) -> list[str]:
    """Differences between two recordings ([] = equivalent); prints the phase table when asked. `presentation="fresher"`: mid-stream chunks may have the candidate AHEAD of the
    baseline on entities / last_seen / first_seen (never behind); the final chunk is always exact. `dead_rows="fresher"` (opt-in) also applies that rule to the incidents that are no
    longer open (merged / closed: frozen history, which keeps whatever its last update before the merge held) in the FINAL chunk; open incidents stay exact.
    `refresh="drained"|"lagged"`: the candidate defers its incident refresh (see the module docstring); A is still an inline baseline."""
    ca, ma = load(pa)
    cb, mb = load(pb)
    problems: list[str] = []
    tally: Counter[str] = Counter()
    if len(ca) != len(cb):
        problems.append(f"chunk count {len(ca)} != {len(cb)}")
    last = min(len(ca), len(cb)) - 1
    for n, (x, y) in enumerate(zip(ca, cb, strict=False)) if refresh == "inline" else ():
        xs, ys = _normalise(x["snapshot"], strict_order), _normalise(y["snapshot"], strict_order)
        if presentation == "fresher" and n < last:
            _relax_presentation(xs, ys, tally)
        elif dead_rows == "fresher" and n == last:
            _relax_presentation(xs, ys, tally, only_dead=True)
        d = diff(xs, ys)
        if x["consumed"] != y["consumed"]:
            d.insert(0, f"consumed {x['consumed']} != {y['consumed']}")
        if d:
            problems.append(f"first difference at chunk {x['chunk']}: " + "; ".join(d))
            break
    if refresh != "inline":
        problems += _compare_refreshed(ca, cb, refresh, strict_order, presentation, dead_rows, lag_chunks, tally, show_metrics)
    if (presentation == "fresher" or dead_rows == "fresher") and show_metrics:
        print("presentation=fresher: candidate ahead of baseline mid-stream (incident-chunks accepted): " + (", ".join(f"{k} {tally[k]}" for k in PRESENTATION_FIELDS) or "none") + "; final chunk exact")
    if show_metrics and ma and mb:
        print(f"{'':34}{'A (baseline)':>14}{'B (candidate)':>16}")
        for k in ("events", "statements", "wall_s", "cpu_s"):
            print(f"{k:34}{ma.get(k, '-'):>14}{mb.get(k, '-'):>16}")
        for k in sorted(set(ma.get("phases", {})) | set(mb.get("phases", {}))):
            pa_, pb_ = ma.get("phases", {}).get(k, {}), mb.get("phases", {}).get(k, {})
            print(f"{k:34}{pa_.get('cpu_s', '-'):>10} s x{pa_.get('calls', 0):<4}{pb_.get('cpu_s', '-'):>11} s x{pb_.get('calls', 0):<4}")
    return problems


# ------------------------------------------------------------------------------------------------------------- the driver


def _record_in(tree: Path, out: Path, a: argparse.Namespace, database_url: str | None, refresh: str = "inline") -> None:
    cmd = [sys.executable, "-W", "ignore", str(HERE), "record", "--out", str(out), "--stream", a.stream, "--events", str(a.events), "--chunk", str(a.chunk), "--seed", str(a.seed)]
    if refresh != "inline":
        cmd += ["--refresh", refresh, "--drain-hook", a.drain_hook or ""]
    if database_url:
        cmd += ["--database-url", database_url]
    if a.random_ids:
        cmd.append("--random-ids")
    r = subprocess.run(cmd, cwd=tree, check=False)  # noqa: S603
    if r.returncode:
        raise SystemExit(f"recording failed in {tree} (exit {r.returncode})")


def run(a: argparse.Namespace) -> int:
    root = HERE.parents[2]  # repository root (this file is AI/evals/incident_equivalence.py)
    tmp = Path(tempfile.mkdtemp(prefix="tp-equiv-run-"))
    base_tree = root
    if a.baseline_ref:
        base_tree = tmp / "baseline"
        subprocess.run(["git", "worktree", "add", "--detach", str(base_tree), a.baseline_ref], cwd=root, check=True)  # noqa: S603, S607
    try:
        if a.database_url and a.database_url == (a.baseline_database_url or a.database_url):
            raise SystemExit("on a shared database the second run would see the first run's data: give the baseline its own empty, migrated database with --baseline-database-url")
        _record_in(base_tree, tmp / "a.jsonl", a, a.baseline_database_url or a.database_url)
        _record_in(root, tmp / "b.jsonl", a, a.database_url, a.refresh)  # (the baseline is always inline: only the candidate defers its refresh)
        problems = compare_files(str(tmp / "a.jsonl"), str(tmp / "b.jsonl"), strict_order=a.strict_order, presentation=a.presentation, dead_rows=a.dead_rows, refresh=a.refresh,
                                 lag_chunks=a.lag_chunks)
    finally:
        if a.baseline_ref:
            subprocess.run(["git", "worktree", "remove", "--force", str(base_tree)], cwd=root, check=False)  # noqa: S603, S607
    print("EQUIVALENT" if not problems else "DIFFERENT: " + " | ".join(problems))
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("record", "run"):
        p = sub.add_parser(name)
        p.add_argument("--stream", choices=STREAMS, default="gate")
        p.add_argument("--events", type=int, default=2000)
        p.add_argument("--chunk", type=int, default=100)
        p.add_argument("--seed", type=int, default=1)
        p.add_argument("--random-ids", action="store_true", help="keep the random ULIDs (two identical runs can then differ: see _deterministic_ids)")
        p.add_argument("--database-url", default=None, help="default: a fresh SQLite file; a Postgres URL must point at a migrated, seeded database (a fresh copy of the same template for each tree)")
        p.add_argument("--refresh", choices=("inline", "drained", "lagged"), default="inline", help="how the CANDIDATE's incident refresh runs: inline (today), drained (a deferred refresher run to idle at every chunk "
                       "boundary: the correctness test), lagged (not drained mid-stream, drained before the final snapshot)")
        p.add_argument("--drain-hook", default=None, help="builtin (the candidate's triagepilot_api.detection.incident_refresh: maybe_drain / drain(force=True)), or package.module:callable, zero arguments, returns when the incident refresher has nothing pending "
                       "(needed by --refresh drained|lagged)")
        if name == "record":
            p.add_argument("--out", required=True)
        else:
            p.add_argument("--lag-chunks", type=int, default=2, help="lagged: the most chunks a page may appear after the baseline's (a chunk is about 2 s at 50 eps per tenant)")
            p.add_argument("--baseline-database-url", default=None, help="with --database-url (Postgres): the BASELINE tree's own empty, migrated database; --database-url is then the candidate's")
            p.add_argument("--baseline-ref", default=None, help="git ref to compare against (default: this tree against itself, a determinism check)")
            p.add_argument("--strict-order", action="store_true")
            p.add_argument("--presentation", choices=("exact", "fresher"), default="exact", help="fresher: mid-stream, the candidate may be AHEAD on incident entities / last_seen / first_seen; the final chunk is exact")
            p.add_argument("--dead-rows", choices=("exact", "fresher", "lagged"), default="exact", help="fresher: in the final chunk, merged / closed incidents (frozen history) may also be ahead on those fields; open ones stay exact. "
                           "lagged (--refresh lagged only): in the final chunk a merged / closed row may hold other members than the baseline's (it froze at a later drain); open ones stay exact, dead rows per status must match, "
                           "and a merged row's alerts must still sit in an open incident")
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    c.add_argument("--strict-order", action="store_true")
    c.add_argument("--presentation", choices=("exact", "fresher"), default="exact")
    c.add_argument("--dead-rows", choices=("exact", "fresher", "lagged"), default="exact")
    c.add_argument("--refresh", choices=("inline", "drained", "lagged"), default="inline")
    c.add_argument("--lag-chunks", type=int, default=2)
    a = ap.parse_args(argv)
    if a.cmd == "record":
        return record(a)
    if a.cmd == "run":
        return run(a)
    problems = compare_files(a.a, a.b, strict_order=a.strict_order, presentation=a.presentation, dead_rows=a.dead_rows, refresh=a.refresh, lag_chunks=a.lag_chunks)
    print("EQUIVALENT" if not problems else "DIFFERENT: " + " | ".join(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
