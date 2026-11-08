"""Incremental per-tenant metric rollups for ``GET /v1/reports/soc-metrics`` (and every report that embeds SocMetrics).

Why: the live computation loads every alert/run/case in the window (531 ms cold at 20k alerts, linear in volume). Instead the data is
kept pre-aggregated in 15-minute UTC buckets (``metric_rollups``). Every timezone's day boundary is a multiple of 15 minutes, so any
report timezone can be served from the same buckets. A read merges the buckets that lie fully inside the window and computes only the
two partial edges (at most 15 minutes each) live, with the SAME aggregation code that builds the buckets, so rollup and live results
agree by construction (``tests/backend/reporting/test_rollups.py`` also compares both against the original full computation).

Write path (OFF the request path): a session that flushes alerts/runs/cases/actions/pages records which (tenant, bucket, facet) it touched, and in
``before_commit`` appends one row per bucket to ``metric_rollup_dirty`` in the same transaction (so a rolled-back write leaves no mark). That is a plain INSERT: it takes
no lock and waits for nobody, however many writers touch the same bucket. ``flush_dirty`` (one leader process, every few seconds) recomputes the marked buckets from the
source rows under a per-bucket advisory lock and deletes the marks it covered; writers and readers never take that lock.

Read path: stored buckets are merged with the head/tail computed live; a bucket that still has a mark is computed live too (the same aggregation code), so the answer is
current the moment a write commits, not when the flusher gets to it. Too many marked buckets in the window (a flusher that is down) means the whole window is computed live.
``build_tenant`` / ``rebuild`` repopulate a tenant from scratch (CLI: ``scripts/rebuild_rollups.py``); a tenant that has never been built is built by the flusher (until
then its metrics are computed live: slower, never wrong).

Facets (each keyed by its own timestamp column):
  a  alerts by first_seen: priority/status counts, technique counts, triage samples, closed-alert update times
  r  runs by created_at: status, verdicts, cost (integer nano-USD), unmetered calls, citation validities
  c  cases: opened (created_at) and closed (status closed, updated_at) with dispositions and close durations
  x  action requests by created_at (pending/approved keep expires_at: "expired" depends on now)
  p  pages by created_at
SLA breaches depend on "now" and open cases, so they are one live indexed COUNT, never rolled up.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.db.models import (
    ActionRequestRow,
    AlertRow,
    CaseRow,
    InvestigationRunRow,
    MetricRollupDirtyRow,
    MetricRollupRow,
    PageRow,
    RollupStateRow,
)
from triagepilot_api.detection import intel
from triagepilot_schemas import (
    ActionStatus,
    AlertStatus,
    MetricSeriesPoint,
    Priority,
    RunStatus,
    SocMetrics,
    TechniqueStat,
)

BUCKET_S = 900
MAX_LIVE_DIRTY = 200  # more marked buckets than this inside a window: compute the whole window live instead of one bucket at a time
FACETS = ("a", "r", "c", "x", "p")
_SLUG = re.compile(r"[^a-z0-9_.-]+")
_CHUNK = 400


def aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def floor_bucket(t: datetime) -> datetime:
    s = int(aware(t).timestamp())
    return datetime.fromtimestamp(s - s % BUCKET_S, UTC)


def ceil_bucket(t: datetime) -> datetime:
    f = floor_bucket(t)
    return f if f == aware(t) else f + timedelta(seconds=BUCKET_S)


def iso(t: datetime) -> str:
    return aware(t).astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def slug(text_: str, limit: int = 40) -> str:
    return _SLUG.sub("_", text_.strip().lower())[:limit].strip("_") or "unspecified"


# ---------------------------------------------------------------- aggregation (pure: used by buckets AND live edges)


def agg_alerts(rows: Iterable[Any], first_run: dict[str, datetime], quantize: bool) -> dict[str, Any]:
    """rows: (id, priority, status, attack_techniques, first_seen, last_seen, created_at, updated_at)."""
    prio: Counter[str] = Counter()
    status: Counter[str] = Counter()
    tech: dict[str, list[Any]] = {}
    triage: list[float] = []
    at: Counter[str] = Counter()
    closed_upd: Counter[str] = Counter()
    n = 0
    for aid, p, st, techs, first_seen, last_seen, created_at, updated_at in rows:
        n += 1
        prio[p] += 1
        status[st] += 1
        for t in set(techs or []):
            c = tech.setdefault(t, [0, 0, None])
            c[0] += 1
            c[1] += int(st not in {"closed", "suppressed"})
            ls = iso(last_seen)
            c[2] = ls if c[2] is None or parse_iso(ls) > parse_iso(c[2]) else c[2]
        if aid in first_run:
            d = (aware(first_run[aid]) - aware(created_at)).total_seconds()
            if d >= 0:
                triage.append(d)
        at[iso(floor_bucket(first_seen) if quantize else first_seen)] += 1
        if st == "closed":
            closed_upd[iso(floor_bucket(updated_at) if quantize else updated_at)] += 1
    return {"n": n, "prio": dict(prio), "status": dict(status), "tech": tech, "triage": triage, "at": dict(at), "closed_upd": dict(closed_upd)}


def agg_runs(rows: Iterable[Any], quantize: bool) -> dict[str, Any]:
    """rows: (created_at, status, verdict, usage, result)."""
    status: Counter[str] = Counter()
    verdict: Counter[str] = Counter()
    at: Counter[str] = Counter()
    nano, unmetered, valid, n = 0, 0, [], 0
    for created_at, st, v, usage, result in rows:
        n += 1
        status[st] += 1
        if v:
            verdict[f"verdict:{v}"] += 1
        for u in usage or []:  # an unknown price (None) is excluded from the sum and counted, never treated as 0
            if u.get("cost_usd") is None:
                unmetered += int(u.get("provider") not in ("deterministic", "stub"))
            else:
                nano += round(float(u["cost_usd"]) * 1e9)
        ver = (result or {}).get("verifier")
        if ver and ver.get("citation_validity") is not None:
            valid.append(float(ver["citation_validity"]))
        at[iso(floor_bucket(created_at) if quantize else created_at)] += 1
    return {"n": n, "status": dict(status), "verdict": dict(verdict), "nano": nano, "unmetered": unmetered, "valid": valid, "at": dict(at)}


def agg_cases(opened_rows: Iterable[Any], closed_rows: Iterable[Any]) -> dict[str, Any]:
    """opened_rows: (created_at,)  closed_rows: (created_at, updated_at, closure_reason)."""
    disp: Counter[str] = Counter()
    secs: list[float] = []
    closed = 0
    for created_at, updated_at, reason in closed_rows:
        closed += 1
        if reason:
            disp[f"closed:{slug(reason)}"] += 1
        secs.append((aware(updated_at) - aware(created_at)).total_seconds())
    return {"opened": sum(1 for _ in opened_rows), "closed": closed, "disp": dict(disp), "secs": secs}


def agg_actions(rows: Iterable[Any]) -> dict[str, Any]:
    """rows: (status, expires_at). pending/approved keep expires_at because 'expired' is evaluated against now at read time."""
    status: Counter[str] = Counter()
    open_exp: list[str] = []
    for st, exp in rows:
        if st in ("pending_approval", "approved"):
            open_exp.append(f"{st}|{iso(exp)}")
        else:
            status[st] += 1
    return {"status": dict(status), "open": open_exp}


# ---------------------------------------------------------------- loaders (range based)


def _rng(col: Any, lo: datetime, hi: datetime, hi_incl: bool):  # noqa: ANN401, ANN202
    return (col >= lo, (col <= hi) if hi_incl else (col < hi))


def load_first_runs(db: Session, tenant_id: str, alert_ids: list[str]) -> dict[str, datetime]:
    out: dict[str, datetime] = {}
    for i in range(0, len(alert_ids), _CHUNK):
        chunk = alert_ids[i:i + _CHUNK]
        for aid, mn in db.execute(select(InvestigationRunRow.alert_id, func.min(InvestigationRunRow.created_at)).where(
                InvestigationRunRow.tenant_id == tenant_id, InvestigationRunRow.alert_id.in_(chunk)).group_by(InvestigationRunRow.alert_id)):
            out[aid] = mn
    return out


_ALERT_COLS = (AlertRow.id, AlertRow.priority, AlertRow.status, AlertRow.attack_techniques, AlertRow.first_seen, AlertRow.last_seen,
               AlertRow.created_at, AlertRow.updated_at)


def part_alerts(db: Session, tenant_id: str, lo: datetime, hi: datetime, hi_incl: bool, quantize: bool) -> dict[str, Any]:
    rows = db.execute(select(*_ALERT_COLS).where(AlertRow.tenant_id == tenant_id, *_rng(AlertRow.first_seen, lo, hi, hi_incl))).all()
    return agg_alerts(rows, load_first_runs(db, tenant_id, [r[0] for r in rows]), quantize)


def part_runs(db: Session, tenant_id: str, lo: datetime, hi: datetime, hi_incl: bool, quantize: bool) -> dict[str, Any]:
    rows = db.execute(select(InvestigationRunRow.created_at, InvestigationRunRow.status, InvestigationRunRow.verdict, InvestigationRunRow.usage,
                             InvestigationRunRow.result).where(InvestigationRunRow.tenant_id == tenant_id,
                                                               *_rng(InvestigationRunRow.created_at, lo, hi, hi_incl))).all()
    return agg_runs(rows, quantize)


def part_cases(db: Session, tenant_id: str, lo: datetime, hi: datetime, hi_incl: bool, quantize: bool = False) -> dict[str, Any]:  # noqa: ARG001
    opened = db.execute(select(CaseRow.created_at).where(CaseRow.tenant_id == tenant_id, *_rng(CaseRow.created_at, lo, hi, hi_incl))).all()
    closed = db.execute(select(CaseRow.created_at, CaseRow.updated_at, CaseRow.closure_reason).where(
        CaseRow.tenant_id == tenant_id, CaseRow.status == "closed", *_rng(CaseRow.updated_at, lo, hi, hi_incl))).all()
    return agg_cases(opened, closed)


def part_actions(db: Session, tenant_id: str, lo: datetime, hi: datetime, hi_incl: bool, quantize: bool = False) -> dict[str, Any]:  # noqa: ARG001
    return agg_actions(db.execute(select(ActionRequestRow.status, ActionRequestRow.expires_at).where(
        ActionRequestRow.tenant_id == tenant_id, *_rng(ActionRequestRow.created_at, lo, hi, hi_incl))).all())


def part_pages(db: Session, tenant_id: str, lo: datetime, hi: datetime, hi_incl: bool, quantize: bool = False) -> int:  # noqa: ARG001
    return int(db.execute(select(func.count()).select_from(PageRow).where(
        PageRow.tenant_id == tenant_id, *_rng(PageRow.created_at, lo, hi, hi_incl))).scalar_one())


_PART = {"a": part_alerts, "r": part_runs, "c": part_cases, "x": part_actions, "p": part_pages}


def compute_part(db: Session, tenant_id: str, lo: datetime, hi: datetime, hi_incl: bool, quantize: bool, facets: Iterable[str] = FACETS) -> dict[str, Any]:
    return {f: _PART[f](db, tenant_id, lo, hi, hi_incl, quantize) for f in facets}


# ---------------------------------------------------------------- merge + assemble


def _merge_counters(dst: Counter[str], src: dict[str, int]) -> None:
    for k, v in src.items():
        dst[k] += v


class Merged:
    def __init__(self) -> None:
        self.a_n = 0
        self.prio: Counter[str] = Counter()
        self.status: Counter[str] = Counter()
        self.tech: dict[str, list[Any]] = {}
        self.triage: list[float] = []
        self.a_at: Counter[str] = Counter()
        self.closed_upd: Counter[str] = Counter()
        self.r_n = 0
        self.r_status: Counter[str] = Counter()
        self.verdict: Counter[str] = Counter()
        self.nano = 0
        self.unmetered = 0
        self.valid: list[float] = []
        self.r_at: Counter[str] = Counter()
        self.opened = 0
        self.closed = 0
        self.disp: Counter[str] = Counter()
        self.secs: list[float] = []
        self.act_status: Counter[str] = Counter()
        self.act_open: list[str] = []
        self.pages = 0

    def add(self, part: dict[str, Any]) -> None:
        a = part.get("a")
        if a:
            self.a_n += a["n"]
            _merge_counters(self.prio, a["prio"])
            _merge_counters(self.status, a["status"])
            for t, (n, op, last) in a["tech"].items():
                c = self.tech.setdefault(t, [0, 0, None])
                c[0] += n
                c[1] += op
                if last is not None and (c[2] is None or parse_iso(last) > parse_iso(c[2])):
                    c[2] = last
            self.triage.extend(a["triage"])
            _merge_counters(self.a_at, a["at"])
            _merge_counters(self.closed_upd, a["closed_upd"])
        r = part.get("r")
        if r:
            self.r_n += r["n"]
            _merge_counters(self.r_status, r["status"])
            _merge_counters(self.verdict, r["verdict"])
            self.nano += r["nano"]
            self.unmetered += r["unmetered"]
            self.valid.extend(r["valid"])
            _merge_counters(self.r_at, r["at"])
        c = part.get("c")
        if c:
            self.opened += c["opened"]
            self.closed += c["closed"]
            _merge_counters(self.disp, c["disp"])
            self.secs.extend(c["secs"])
        x = part.get("x")
        if x:
            _merge_counters(self.act_status, x["status"])
            self.act_open.extend(x["open"])
        self.pages += int(part.get("p") or 0)


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p
    lo, hi = math.floor(k), math.ceil(k)
    return round(s[lo] + (s[hi] - s[lo]) * (k - lo), 2)


def assemble(m: Merged, db: Session, tenant_id: str, wf: datetime, wt: datetime, tz_name: str, tz: ZoneInfo, now: datetime) -> SocMetrics:
    by_prio = Counter({p: 0 for p in Priority})
    for k, v in m.prio.items():
        by_prio[Priority(k)] += v
    by_status = Counter({s: 0 for s in AlertStatus})
    for k, v in m.status.items():
        by_status[AlertStatus(k)] += v
    catalog = intel.attack_catalog()
    top = []
    for t, (n, op, last) in sorted(m.tech.items(), key=lambda kv: (-kv[1][0], kv[0]))[:8]:
        info = catalog.get(t)
        top.append(TechniqueStat(technique=t, name=info["name"] if info else t, tactics=info["tactics"] if info else [],
                                 description=info["summary"] if info else "", alert_count=n, open_alert_count=op,
                                 last_seen=parse_iso(last) if last else None, url=intel.technique_url(t)))
    run_status = Counter({s: 0 for s in RunStatus})
    for k, v in m.r_status.items():
        run_status[RunStatus(k)] += v
    verdicts: Counter[str] = Counter(m.verdict)
    verdicts.update(m.disp)
    act_status = Counter({s: 0 for s in ActionStatus})
    for k, v in m.act_status.items():
        act_status[ActionStatus(k)] += v
    for item in m.act_open:
        st, exp = item.split("|", 1)
        act_status[ActionStatus("expired" if parse_iso(exp) <= now else st)] += 1
    horizon = min(now, wt)
    sla = int(db.execute(select(func.count()).select_from(CaseRow).where(
        CaseRow.tenant_id == tenant_id, CaseRow.status.notin_(["resolved", "closed"]), CaseRow.sla_due_at.is_not(None),
        CaseRow.sla_due_at < horizon, CaseRow.created_at <= wt)).scalar_one())

    d0, d1 = wf.astimezone(tz).date(), wt.astimezone(tz).date()
    days = [(d0 + timedelta(days=i)).isoformat() for i in range((d1 - d0).days + 1)]
    series = {d: {"alerts": 0, "closed": 0, "investigations": 0} for d in days}

    def bucket(counter: Counter[str], key: str) -> None:
        for ts, n in counter.items():
            d = parse_iso(ts).astimezone(tz).date().isoformat()
            if d in series:
                series[d][key] += n

    bucket(m.a_at, "alerts")
    bucket(m.closed_upd, "closed")
    bucket(m.r_at, "investigations")
    return SocMetrics(
        window_from=wf, window_to=wt, timezone=tz_name, alerts_ingested=m.a_n,
        alerts_by_priority=dict(by_prio), alerts_by_status=dict(by_status), dispositions=dict(verdicts),
        time_to_triage_p50_s=percentile(m.triage, 0.5), time_to_triage_p90_s=percentile(m.triage, 0.9),
        time_to_close_p50_s=percentile(m.secs, 0.5), investigations_total=m.r_n, investigations_by_status=dict(run_status),
        citation_validity_avg=round(math.fsum(m.valid) / len(m.valid), 3) if m.valid else None, ai_cost_usd=round(m.nano / 1e9, 4),
        **({"ai_unmetered_calls": m.unmetered} if "ai_unmetered_calls" in SocMetrics.model_fields else {}),
        actions_by_status=dict(act_status), cases_opened=m.opened, cases_closed=m.closed, sla_breaches=sla,
        pages_sent=m.pages, top_techniques=top, series=[MetricSeriesPoint(day=d, **v) for d, v in series.items()],
    )


def dirty_buckets(db: Session, tenant_id: str, lo: datetime, hi: datetime) -> dict[datetime, set[str]]:
    """Buckets in [lo, hi) with a write the flusher has not folded in yet, and the facets that write touched. Read-only, no lock."""
    out: dict[datetime, set[str]] = defaultdict(set)
    for b, facets in db.execute(select(MetricRollupDirtyRow.bucket_start, MetricRollupDirtyRow.facets).where(
            MetricRollupDirtyRow.tenant_id == tenant_id, MetricRollupDirtyRow.bucket_start >= lo, MetricRollupDirtyRow.bucket_start < hi)):
        out[aware(b)].update(facets)
    return out


def metrics_from_rollups(db: Session, tenant_id: str, wf: datetime, wt: datetime, tz_name: str, tz: ZoneInfo, now: datetime) -> SocMetrics | None:
    """Full buckets from ``metric_rollups``; the (at most 15 minute) head and tail computed live with the same aggregation; a bucket with an unflushed write is computed
    live as well. None when too many buckets are marked (the caller computes the whole window live). Never takes a lock."""
    wf, wt = aware(wf), aware(wt)
    b0, b1 = ceil_bucket(wf), floor_bucket(wt)
    m = Merged()
    if b1 <= b0:  # shorter than one aligned bucket: all live
        m.add(compute_part(db, tenant_id, wf, wt, True, False))
    else:
        dirty = dirty_buckets(db, tenant_id, b0, b1)  # BEFORE the stored buckets: a flush that lands in between has already written the bucket we are about to read
        if len(dirty) > MAX_LIVE_DIRTY:
            return None
        if wf < b0:
            m.add(compute_part(db, tenant_id, wf, b0, False, False))
        seen: set[datetime] = set()
        for b, data in db.execute(select(MetricRollupRow.bucket_start, MetricRollupRow.data).where(
                MetricRollupRow.tenant_id == tenant_id, MetricRollupRow.bucket_start >= b0, MetricRollupRow.bucket_start < b1)):
            b = aware(b)
            seen.add(b)
            if b in dirty:
                data = {**data, **compute_part(db, tenant_id, b, b + timedelta(seconds=BUCKET_S), False, True, sorted(dirty[b]))}
            m.add(data)
        for b in sorted(set(dirty) - seen):  # a bucket no stored row exists for yet (its first write is still unflushed)
            m.add(compute_part(db, tenant_id, b, b + timedelta(seconds=BUCKET_S), False, True, sorted(dirty[b])))
        m.add(compute_part(db, tenant_id, b1, wt, True, False))
    return assemble(m, db, tenant_id, wf, wt, tz_name, tz, now)


# ---------------------------------------------------------------- maintenance (write path)


def _lock(db: Session, tenant_id: str, bucket: datetime) -> None:
    if db.get_bind().dialect.name == "postgresql":  # serialize concurrent recomputes of one bucket (READ COMMITTED would lose updates)
        key = int.from_bytes(hashlib.sha1(f"{tenant_id}|{iso(bucket)}".encode(), usedforsecurity=False).digest()[:8], "big", signed=True)
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})


def _is_empty(data: dict[str, Any]) -> bool:
    return (not data.get("a", {}).get("n") and not data.get("r", {}).get("n") and not data.get("c", {}).get("opened")
            and not data.get("c", {}).get("closed") and not any(data.get("x", {}).get("status", {}).values())
            and not data.get("x", {}).get("open") and not data.get("p"))


def _empty_parts() -> dict[str, Any]:
    return {"a": agg_alerts([], {}, True), "r": agg_runs([], True), "c": agg_cases([], []), "x": agg_actions([]), "p": 0}


def recompute_bucket(db: Session, tenant_id: str, bucket: datetime, facets: Iterable[str], *, from_scratch: bool = False) -> None:
    """``from_scratch`` (rebuild): the stored data is not trusted and not merged: every facet is the empty value unless ``facets`` computes it."""
    _lock(db, tenant_id, bucket)  # lock first, THEN read the source rows: we see everything committed before us
    row = db.get(MetricRollupRow, (tenant_id, bucket))
    data = _empty_parts() if from_scratch else (dict(row.data) if row is not None else {})
    data.update(compute_part(db, tenant_id, bucket, bucket + timedelta(seconds=BUCKET_S), False, True, facets))
    if _is_empty(data):
        if row is not None:
            db.delete(row)
        return
    if row is None:
        db.add(MetricRollupRow(tenant_id=tenant_id, bucket_start=bucket, data=data))
    else:
        row.data = data  # a new dict object: JSON columns only notice reassignment


def tenant_state(db: Session, tenant_id: str) -> RollupStateRow | None:
    return db.get(RollupStateRow, tenant_id)


def build_tenant(tenant_id: str) -> dict[str, int]:
    """Build (or repair) one tenant's rollups, in the flusher / CLI (never on a request). The state row is committed FIRST, so every write from then on is marked and the
    flusher folds it in; the marks that already exist are covered by the rebuild itself and removed with it."""
    from triagepilot_api.db.base import tenant_session

    with tenant_session(tenant_id) as db:
        if db.get(RollupStateRow, tenant_id) is None:
            db.add(RollupStateRow(tenant_id=tenant_id, complete=False, built_at=utcnow()))
    with tenant_session(tenant_id) as db:
        covered = list(db.execute(select(MetricRollupDirtyRow.id).where(MetricRollupDirtyRow.tenant_id == tenant_id)).scalars())
        res = rebuild(db, tenant_id)
        for i in range(0, len(covered), _CHUNK):
            db.execute(delete(MetricRollupDirtyRow).where(MetricRollupDirtyRow.tenant_id == tenant_id, MetricRollupDirtyRow.id.in_(covered[i:i + _CHUNK])))
    return res


def flush_dirty(tenant_ids: Iterable[str] | None = None, *, per_tenant: int = 500) -> int:
    """Fold marked buckets into ``metric_rollups`` (and build tenants that have no rollups yet). Run by ONE process at a time (lease ``rollup-flusher``); the per-bucket
    advisory lock only protects against a second flusher or a rebuild. Returns the marks handled (0 = nothing left to do)."""
    from triagepilot_api.db.base import system_session, tenant_session
    from triagepilot_api.db.models import TenantRow

    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    if tenant_ids is not None:
        tenants = [t for t in tenants if t in set(tenant_ids)]
    handled = 0
    for tid in tenants:
        with tenant_session(tid, read_only=True) as db:
            state = db.get(RollupStateRow, tid)
            built = state is not None and state.complete
        if not built:
            build_tenant(tid)
            handled += 1
            continue
        with tenant_session(tid) as db:
            marks = db.execute(select(MetricRollupDirtyRow.id, MetricRollupDirtyRow.bucket_start, MetricRollupDirtyRow.facets).where(
                MetricRollupDirtyRow.tenant_id == tid).order_by(MetricRollupDirtyRow.bucket_start).limit(per_tenant)).all()
            if not marks:
                continue
            todo: dict[datetime, set[str]] = defaultdict(set)
            for _id, b, facets in marks:
                todo[aware(b)].update(facets)
            for b in sorted(todo):  # fixed order: no lock-order deadlocks between flushers
                recompute_bucket(db, tid, b, sorted(todo[b]))
            ids = [m[0] for m in marks]
            for i in range(0, len(ids), _CHUNK):  # only the marks READ above: one that arrived meanwhile stays for the next round
                db.execute(delete(MetricRollupDirtyRow).where(MetricRollupDirtyRow.tenant_id == tid, MetricRollupDirtyRow.id.in_(ids[i:i + _CHUNK])))
            handled += len(marks)
    return handled


def rebuild(db: Session, tenant_id: str) -> dict[str, int]:
    """Recompute every bucket for the tenant from the source rows (idempotent, safe while writes continue: each bucket is locked and
    recomputed from committed data, and the state row is committed first so concurrent writers maintain buckets from then on)."""
    state = db.get(RollupStateRow, tenant_id)
    if state is None:
        state = RollupStateRow(tenant_id=tenant_id, complete=False, built_at=utcnow())
        db.add(state)
        db.flush()
    state.complete = False
    keys: dict[datetime, set[str]] = defaultdict(set)
    for f, col, model in (("a", AlertRow.first_seen, AlertRow), ("r", InvestigationRunRow.created_at, InvestigationRunRow),
                          ("c", CaseRow.created_at, CaseRow), ("c", CaseRow.updated_at, CaseRow),
                          ("x", ActionRequestRow.created_at, ActionRequestRow), ("p", PageRow.created_at, PageRow)):
        for (t,) in db.execute(select(col).where(model.tenant_id == tenant_id).distinct()):
            keys[floor_bucket(t)].add(f)
    for (b,) in db.execute(select(MetricRollupRow.bucket_start).where(MetricRollupRow.tenant_id == tenant_id)):
        keys[aware(b)].update(FACETS)  # stale rows (data that no longer exists) are recomputed to empty and removed
    for b in sorted(keys):
        recompute_bucket(db, tenant_id, b, sorted(keys[b]), from_scratch=True)
    db.flush()
    state.complete, state.built_at = True, utcnow()
    return {"buckets": len(keys)}


# the write-path tracker -----------------------------------------------------------------------------------------------------


def _track(session: Session, tenant_id: str, bucket: datetime | None, facet: str) -> None:
    if bucket is not None:
        session.info.setdefault("tp_rollup", {}).setdefault((tenant_id, floor_bucket(bucket)), set()).add(facet)


def install(factory: Any) -> None:  # noqa: ANN401 - a sessionmaker
    from sqlalchemy import event, inspect

    def old_value(obj: Any, attr: str) -> Any:  # noqa: ANN401
        hist = inspect(obj).attrs[attr].history
        return hist.deleted[0] if hist.deleted else None

    @event.listens_for(factory, "after_flush")
    def _after_flush(session: Session, _ctx: Any) -> None:  # noqa: ANN401
        if session.info.get("tp_rollup_busy"):
            return
        for obj, kind in [*((o, "new") for o in session.new), *((o, "dirty") for o in session.dirty), *((o, "deleted") for o in session.deleted)]:
            tid = getattr(obj, "tenant_id", None)
            if not tid:
                continue
            if isinstance(obj, AlertRow):
                _track(session, tid, obj.first_seen, "a")
                if kind == "dirty":
                    _track(session, tid, old_value(obj, "first_seen"), "a")
            elif isinstance(obj, InvestigationRunRow):
                _track(session, tid, obj.created_at, "r")
                if kind in ("new", "deleted"):  # the first run of an alert changes that alert's triage time
                    session.info.setdefault("tp_rollup_alerts", set()).add((tid, obj.alert_id))
            elif isinstance(obj, CaseRow):
                _track(session, tid, obj.created_at, "c")
                _track(session, tid, obj.updated_at, "c")
                if kind == "dirty":
                    _track(session, tid, old_value(obj, "updated_at"), "c")
            elif isinstance(obj, ActionRequestRow):
                _track(session, tid, obj.created_at, "x")
            elif isinstance(obj, PageRow):
                _track(session, tid, obj.created_at, "p")

    @event.listens_for(factory, "before_commit")
    def _before_commit(session: Session) -> None:
        if session.info.get("tp_rollup_busy"):
            return
        session.flush()  # tracked normally: changes made since the last explicit flush are recorded before we look
        pending: dict[tuple[str, datetime], set[str]] = session.info.pop("tp_rollup", {})
        alerts: set[tuple[str, str]] = session.info.pop("tp_rollup_alerts", set())
        if not pending and not alerts:
            return
        session.info["tp_rollup_busy"] = True
        try:
            for tid, aid in alerts:  # run created/deleted -> that alert's first_seen bucket (triage facet)
                fs = session.execute(select(AlertRow.first_seen).where(AlertRow.tenant_id == tid, AlertRow.id == aid)).scalar_one_or_none()
                if fs is not None:
                    pending.setdefault((tid, floor_bucket(fs)), set()).add("a")
            now = utcnow()
            for (tid, bucket) in sorted(pending, key=lambda k: (k[0], k[1])):
                if session.get(RollupStateRow, tid) is None:  # never built: the flusher builds it from the source rows (and a read computes live until then)
                    continue
                # an append-only mark: a plain INSERT, no lock, no wait. The flusher recomputes the bucket later; a read computes it live meanwhile.
                session.add(MetricRollupDirtyRow(id=new_id("rd"), tenant_id=tid, bucket_start=bucket, facets="".join(sorted(pending[(tid, bucket)])), marked_at=now))
            session.flush()
        finally:
            session.info["tp_rollup_busy"] = False

    @event.listens_for(factory, "after_rollback")
    def _rb(session: Session) -> None:
        session.info.pop("tp_rollup", None)
        session.info.pop("tp_rollup_alerts", None)
