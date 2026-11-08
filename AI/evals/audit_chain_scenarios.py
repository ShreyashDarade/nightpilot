"""End-to-end scenarios for the deferred audit hash chain (migration 0037), run against a real Postgres as the application role, with writers and the chainer running for real.

    python -m evals.audit_chain_scenarios --app-url postgresql+psycopg://triagepilot_app:...@host/db --owner-url postgresql+psycopg://postgres:...@host/db [--seconds 30] [--out result.json]

The database must be migrated to head (0037 or later) with the application role in place; the scenarios create their own tenants and leave the rest alone. The owner URL is a role that
can disable the append-only triggers (the attack the chain exists to detect). Exit code 0 only if every check holds; the JSON written to --out (and printed) has the numbers.

  a. the unchained tail under load: N writers doing audited transactions with the chainer running; the tail's size and age are sampled twice a second;
  b. the chainer stopped: past TP_AUDIT_CHAIN_STALL_S verification fails with `chainer_stalled`, and the TPAuditChainStalled condition (no completed pass for 60 s) holds;
  c. poisoned markers (the application role may INSERT markers): one for an event that is already chained (dropped, never linked twice) and one for an event that does not exist (flagged
     by verify as orphan_pending); the chainer keeps linking either way;
  d. the chainer restarted after the stall: it catches up, and verification is ok again;
  e. owner-level tampering: altering a chained event, deleting a chain link, or moving the head is detected; altering an event that is still unchained is NOT (the documented window), and
     is reported as such.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # repository root (this file is AI/evals/audit_chain_scenarios.py)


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


def _bootstrap(app_url: str, tree: str, stall_s: float) -> None:
    os.environ.update({
        "TP_ENV": "test", "TP_DATABASE_URL": app_url, "TP_SCHEDULER_ENABLED": "false", "TP_AUDIT_CHAIN_MODE": "deferred", "TP_AUDIT_CHAIN_STALL_S": str(stall_s),
        "TP_JWT_SECRET": "scenario-jwt-secret-0123456789abcdef0123456789", "TP_RUN_TOKEN_SECRET": "scenario-run-secret-0123456789abcdef0123456789",
        "TP_SECRETS_KEY": "scenario-secrets-key-0123456789abcdef0123456789", "TP_BLOB_DIR": str(ROOT / ".scenario_blobs"),
    })
    sys.path[:0] = _tree_paths(tree)


def run(app_url: str, owner_url: str, seconds: float, tree: str, writers: int, rate: float, stall_s: float) -> dict:
    _bootstrap(app_url, tree, stall_s)
    from sqlalchemy import create_engine, delete, func, select, text

    from triagepilot_api.core import metrics
    from triagepilot_api.db.base import system_session, tenant_session
    from triagepilot_api.db.models import (
        AuditChainRow,
        AuditEventRow,
        AuditHeadRow,
        AuditPendingRow,
        TenantRow,
    )
    from triagepilot_api.trust import audit, audit_sink

    res: dict = {"writers": writers, "rate_tx_per_s": rate, "stall_bound_s": stall_s, "checks": {}}
    checks = res["checks"]

    def check(name: str, ok: bool, detail: object = None) -> None:
        checks[name] = {"ok": bool(ok), "detail": detail}

    def new_tenant() -> str:
        t = f"tnt_ac_{uuid.uuid4().hex[:10]}"
        with system_session() as db:
            db.add(TenantRow(id=t, name=t))
        return t

    def write(tid: str, n: int = 2, tag: str = "w") -> None:
        with tenant_session(tid) as db:
            for k in range(n):
                audit.record(db, tenant_id=tid, actor="usr_scenario", action="scenario.write", resource=tag, correlation_id=f"{tag}-{k}-{uuid.uuid4().hex[:6]}")

    def verify(tid: str) -> audit_sink.VerifyResult:
        with tenant_session(tid) as db:
            return audit_sink.verify(db, tid)

    def stats(tid: str) -> tuple[int, float]:
        with tenant_session(tid, read_only=True) as db:
            return audit.pending_stats(db, tid)

    def counts(tid: str) -> dict:
        with tenant_session(tid, read_only=True) as db:
            return {"events": db.execute(select(func.count()).select_from(AuditEventRow).where(AuditEventRow.tenant_id == tid)).scalar_one(),
                    "chained": db.execute(select(func.count()).select_from(AuditChainRow).where(AuditChainRow.tenant_id == tid)).scalar_one(),
                    "pending": db.execute(select(func.count()).select_from(AuditPendingRow).where(AuditPendingRow.tenant_id == tid)).scalar_one(),
                    "head": (lambda h: None if h is None else h.count)(db.get(AuditHeadRow, tid))}

    stop_w, stop_c = threading.Event(), threading.Event()
    chainer_runs: list[float] = []
    errors: list[str] = []

    def writer(i: int, tids: list[str]) -> None:
        r = random.Random(i)
        per = rate / max(1, writers)
        while not stop_w.is_set():
            time.sleep(r.expovariate(per))
            try:
                write(r.choice(tids), 2, f"w{i}")
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e)[:120])

    def chainer() -> None:
        while not stop_c.is_set():
            time.sleep(1.0)
            if stop_c.is_set():
                break
            try:
                t0 = time.monotonic()
                audit.run_due([t for t in live_tenants])
                chainer_runs.append(time.monotonic() - t0)
            except Exception as e:  # noqa: BLE001
                errors.append("chainer " + repr(e)[:120])

    t1, t2 = new_tenant(), new_tenant()
    live_tenants = [t1, t2]
    check("a_setup_tenants_empty", counts(t1)["events"] == 0)

    # ---- a. the unchained tail under load, chainer running
    ws = [threading.Thread(target=writer, args=(i, live_tenants), daemon=True) for i in range(writers)]
    ch = threading.Thread(target=chainer, daemon=True)
    for t in ws + [ch]:
        t.start()
    samples: list[tuple[int, float]] = []
    t_end = time.monotonic() + seconds
    while time.monotonic() < t_end:
        time.sleep(0.5)
        s = [stats(t) for t in live_tenants]
        samples.append((sum(x[0] for x in s), max(x[1] for x in s)))
    stop_w.set()
    for t in ws:
        t.join(5)
    time.sleep(2.5)  # two chainer passes: the tail drains once the writers stop
    tail_n = sorted(n for n, _a in samples)
    tail_age = sorted(a for _n, a in samples)
    pct = lambda arr, p: arr[min(len(arr) - 1, int(len(arr) * p))] if arr else 0  # noqa: E731
    res["a_tail"] = {"samples": len(samples), "events_p50": pct(tail_n, .5), "events_p95": pct(tail_n, .95), "events_max": tail_n[-1] if tail_n else 0,
                     "age_s_p50": round(pct(tail_age, .5), 2), "age_s_p95": round(pct(tail_age, .95), 2), "age_s_max": round(tail_age[-1] if tail_age else 0, 2),
                     "chainer_pass_s_p95": round(pct(sorted(chainer_runs), .95), 3), "chainer_passes": len(chainer_runs),
                     "lag_gauge_s": metrics.REGISTRY.get_sample_value("tp_audit_chain_lag_seconds")}
    c1, c2 = counts(t1), counts(t2)
    check("a_tail_age_is_about_a_chainer_interval", (tail_age[-1] if tail_age else 0) < 5.0, res["a_tail"])
    check("a_tail_drains_and_chain_is_complete", c1["pending"] == 0 and c2["pending"] == 0 and c1["chained"] == c1["events"] == c1["head"] and c2["chained"] == c2["events"] == c2["head"], [c1, c2])
    v1, v2 = verify(t1), verify(t2)
    check("a_verify_ok_after_load", v1.ok and v2.ok and v1.unchained == 0 and v2.unchained == 0, [v1.ok, v1.reason, v2.ok, v2.reason])
    check("a_no_writer_or_chainer_errors", not errors, errors[:3])

    # ---- b. the chainer stopped
    stop_c.set()
    ch.join(5)
    gauge = lambda name: metrics.REGISTRY.get_sample_value(name)  # noqa: E731
    last_run_before = gauge("tp_audit_chain_last_run_timestamp_seconds") or time.time()  # (the gauge, else now: the chainer was joined a moment ago)
    write(t1, 3, "stalled")
    t_stop = time.monotonic()
    ok_early = verify(t1)  # the tail is seconds old: below the bound, ok over the chained prefix with the tail reported
    check("b_below_the_bound_verify_reports_the_tail", ok_early.ok and ok_early.unchained == 3, [ok_early.ok, ok_early.unchained, round(ok_early.oldest_unchained_age_s, 1)])
    while time.monotonic() - t_stop < stall_s + 1.0:
        time.sleep(0.5)
    v = verify(t1)
    res["b_stalled"] = {"ok": v.ok, "reason": v.reason, "unchained": v.unchained, "oldest_unchained_age_s": round(v.oldest_unchained_age_s, 1), "chained_through_pos": v.chained_through_pos}
    check("b_verify_fails_chainer_stalled_past_the_bound", (not v.ok) and v.reason == "chainer_stalled" and v.unchained == 3, res["b_stalled"])
    check("b_other_tenant_unaffected", verify(t2).ok)
    # TPAuditChainStalled: max(tp_audit_chain_lag_seconds) > 300 or (last_run > 0 and time() - last_run > 60); the rule's `for: 2m` is promtool's (deploy/prod/observability/prometheus/tests)
    while time.time() - last_run_before < 61.0:
        time.sleep(1.0)
    last_run = gauge("tp_audit_chain_last_run_timestamp_seconds") or last_run_before
    cond = (last_run > 0 and time.time() - last_run > 60) or (gauge("tp_audit_chain_lag_seconds") or 0) > 300
    res["b_alert_condition"] = {"seconds_since_last_pass": round(time.time() - last_run, 1), "condition_true": bool(cond)}
    check("b_TPAuditChainStalled_condition_holds", cond, res["b_alert_condition"])

    # ---- c. poisoned markers, then d. restart and catch up
    with tenant_session(t2) as db:
        chained_id = db.execute(select(AuditEventRow.id).where(AuditEventRow.tenant_id == t2).limit(1)).scalar_one()
        db.add(AuditPendingRow(tenant_id=t2, event_id=chained_id))  # already chained
    write(t2, 3, "after_poison")
    pre = counts(t2)
    audit.run_due([t2])
    post = counts(t2)
    vv = verify(t2)
    check("c_marker_for_a_chained_event_is_dropped_not_linked_twice", post["chained"] == pre["chained"] + 3 and post["pending"] == 0 and post["head"] == post["chained"] and vv.ok, [pre, post, vv.ok, vv.reason])
    orphan = f"aud_orphan_{uuid.uuid4().hex[:8]}"
    with tenant_session(t2) as db:
        db.add(AuditPendingRow(tenant_id=t2, event_id=orphan))
    write(t2, 2, "after_orphan")
    audit.run_due([t2])
    vo = verify(t2)
    check("c_chainer_keeps_going_past_an_orphan_marker", counts(t2)["chained"] == post["chained"] + 2, counts(t2))
    check("c_verify_flags_the_orphan_marker", (not vo.ok) and ("orphan" in str(vo.broken_at) or "orphan" in str(vo.reason)), [vo.ok, vo.broken_at, vo.reason])
    with tenant_session(t2) as db:
        db.execute(delete(AuditPendingRow).where(AuditPendingRow.tenant_id == t2, AuditPendingRow.event_id == orphan))
    check("c_verify_ok_once_the_orphan_is_removed", verify(t2).ok)

    t0 = time.monotonic()
    linked = audit.run_due([t1])
    d_secs = time.monotonic() - t0
    vd = verify(t1)
    res["d_catch_up"] = {"linked": linked, "seconds": round(d_secs, 3), "verify_ok": vd.ok, "reason": vd.reason, "unchained": vd.unchained}
    check("d_restart_catches_up_and_verify_is_ok_again", linked == 3 and vd.ok and vd.unchained == 0 and vd.reason != "chainer_stalled", res["d_catch_up"])

    # ---- e. owner-level tampering
    owner = create_engine(owner_url)
    triggers = (("audit_events", "audit_events_append_only"), ("audit_chain", "audit_chain_append_only"))

    def as_owner(sql: str, **params: object) -> None:
        with owner.begin() as conn:
            for tbl, trg in triggers:
                conn.execute(text(f"ALTER TABLE {tbl} DISABLE TRIGGER {trg}"))
            try:
                conn.execute(text(sql), params)
            finally:
                for tbl, trg in triggers:
                    conn.execute(text(f"ALTER TABLE {tbl} ENABLE TRIGGER {trg}"))

    try:
        with owner.connect() as conn:  # the owner reads across tenants (and past RLS)
            ev = conn.execute(text("SELECT id, details, pos FROM audit_events e JOIN audit_chain c ON c.event_id = e.id WHERE c.tenant_id = :t ORDER BY pos OFFSET 5 LIMIT 1"), {"t": t1}).one()
        eid, original = ev[0], ev[1]
        as_owner("UPDATE audit_events SET details = CAST(:d AS jsonb) WHERE id = :i", d=json.dumps({"tampered": True}), i=eid)
        vt = verify(t1)
        check("e_altered_chained_event_is_detected", (not vt.ok) and (vt.broken_at == eid), [vt.ok, vt.broken_at, eid])
        as_owner("UPDATE audit_events SET details = CAST(:d AS jsonb) WHERE id = :i", d=json.dumps(original), i=eid)
        check("e_verify_ok_after_the_original_is_restored", verify(t1).ok)

        with owner.connect() as conn:
            link = conn.execute(text("SELECT pos, event_id, prev_hash, hash FROM audit_chain WHERE tenant_id = :t ORDER BY pos OFFSET 7 LIMIT 1"), {"t": t1}).one()
        as_owner("DELETE FROM audit_chain WHERE tenant_id = :t AND pos = :p", t=t1, p=link[0])
        vg = verify(t1)
        check("e_deleted_chain_link_is_detected", not vg.ok, [vg.ok, vg.broken_at, vg.reason])
        as_owner("INSERT INTO audit_chain (tenant_id, pos, event_id, prev_hash, hash) VALUES (:t, :p, :e, :ph, :h)", t=t1, p=link[0], e=link[1], ph=link[2], h=link[3])
        check("e_verify_ok_after_the_link_is_restored", verify(t1).ok)

        with owner.begin() as conn:
            head = conn.execute(text("SELECT last_hash, count FROM audit_heads WHERE tenant_id = :t"), {"t": t1}).one()
            conn.execute(text("UPDATE audit_heads SET count = count - 1 WHERE tenant_id = :t"), {"t": t1})
        vh = verify(t1)
        check("e_moved_head_is_detected", (not vh.ok) and vh.broken_at == "head_mismatch", [vh.ok, vh.broken_at, vh.reason])
        with owner.begin() as conn:
            conn.execute(text("UPDATE audit_heads SET last_hash = :h, count = :c WHERE tenant_id = :t"), {"h": head[0], "c": head[1], "t": t1})
        check("e_verify_ok_after_the_head_is_restored", verify(t1).ok)

        # the documented window: an event altered BEFORE the chainer links it is hashed as altered, and nothing notices
        write(t1, 1, "window")
        with tenant_session(t1, read_only=True) as db:
            wid = db.execute(select(AuditPendingRow.event_id).where(AuditPendingRow.tenant_id == t1)).scalars().first()
        as_owner("UPDATE audit_events SET details = CAST(:d AS jsonb) WHERE id = :i", d=json.dumps({"tampered_before_chaining": True}), i=wid)
        audit.run_due([t1])
        vw = verify(t1)
        res["e_window"] = {"event_altered_before_chaining": wid, "verify_ok": vw.ok}
        check("e_unchained_tamper_is_NOT_detectable_by_design", vw.ok, "expected: the window is the chainer interval (tp_audit_chain_lag_seconds); the external sink and the lag alerts are the controls")
    finally:
        owner.dispose()

    res["counts"] = {"t1": counts(t1), "t2": counts(t2)}
    res["all_ok"] = all(c["ok"] for c in checks.values())
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app-url", required=True)
    ap.add_argument("--owner-url", required=True)
    ap.add_argument("--seconds", type=float, default=30.0, help="scenario a: how long the writers run")
    ap.add_argument("--writers", type=int, default=4)
    ap.add_argument("--rate", type=float, default=40.0, help="audited transactions per second in total (2 events each)")
    ap.add_argument("--stall-s", type=float, default=5.0, help="TP_AUDIT_CHAIN_STALL_S for the run (the production default is 120)")
    ap.add_argument("--tree", default=str(ROOT), help="source tree under test (default: this repo)")
    ap.add_argument("--out")
    a = ap.parse_args()
    res = run(a.app_url, a.owner_url, a.seconds, a.tree, a.writers, a.rate, a.stall_s)
    text_ = json.dumps(res, indent=1, default=str)
    if a.out:
        Path(a.out).write_text(text_, "utf-8")
    print(text_)
    for name, c in res["checks"].items():
        print(("PASS " if c["ok"] else "FAIL ") + name)
    return 0 if res["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
