"""The debounced incident refresh: incidents are recomputed OFF the intake write turn.

Why (gate r8): after correlation was made cheap, ``refresh_incidents`` was still about half of a chunk's CPU at 15-25k events per tenant, and most of it was recomputing the same few
large components again for every 100-event chunk. A turn now writes alerts, links and posting rows and, instead of recomputing, MARKS the touched alerts in ``incident_dirty`` (same
transaction, so a mark exists exactly when its alerts do and a crash loses nothing). The consumer then drains the marks between chunks, under the same tenant turn, recomputing each
component once however many chunks touched it.

* Debounce: a mark is due ``incident_debounce_s`` (2 s) after its EARLIEST unrefreshed touch, ``incident_debounce_routine_s`` (4 s) for a routine seed (no technique, priority <= medium),
  counting the time until the consumer can next look (an EWMA of a chunk plus a drain: checks happen at chunk boundaries). When anything is due the drain takes every dirty mark of the
  tenant. Nothing waits longer than ``incident_lag_cap_s`` (8 s) from its earliest touch: when age + the expected next look would reach it, the consumer drains now (at the end of a chunk)
  or before the next chunk (backpressure: intake slows, incidents do not go stale).
* Paging: a touched alert at high or critical priority (``incident_immediate_priorities``) is refreshed inline in its turn, exactly as before. Everything else is bounded by the lag
  cap, inside the 10 s paging SLO; the drain pages with the same code, so an incident that tips to critical there pages once.
* The size caps must not see stale incident sizes. ``sizes_for`` carries the size guard's union-find from turn to turn until the next full drain (incident rows as of the last drain plus
  every link made since: what inline sees), valid only while this process wrote every dirty mark and nobody changed an open incident behind it (the watermark); otherwise the tenant is
  drained first. Mixed with the synchronous API path (inline, under the same tenant turn) this is safe.
* A seed whose refresh keeps failing is bisected out, retried, then quarantined (``incident_quarantine_attempts``) and put back after ``incident_quarantine_cooldown_s``.

``TP_INCIDENT_REFRESH=inline`` restores the old behaviour exactly (refresh inside the turn, no marks).
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, case, delete, func, or_, select, update
from sqlalchemy.orm import Session

from triagepilot.telemetry import utcnow
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import AlertRow, IncidentDirtyRow, IncidentRow
from triagepilot_api.detection.correlation_bound import ROUTINE_PRIORITIES, SizeBound, open_component_lookup

log = logging.getLogger("triagepilot.incident_refresh")
_MARK_CHUNK = 1000


def deferred() -> bool:
    return get_settings().incident_refresh == "deferred"


def _immediate_priorities() -> set[str]:
    return {p.strip() for p in get_settings().incident_immediate_priorities.split(",") if p.strip()}


# ------------------------------------------------------------------ the carried size guard


@dataclass
class _Carry:
    """What the size guard knows beyond the persisted incident rows: ``bound`` (its union-find), ``known`` (the dirty alert ids this process has marked and not seen drained) and
    ``watermark`` (the open incidents as this process last left them)."""

    bound: SizeBound | None
    known: set[str] = field(default_factory=set)
    watermark: tuple[int, Any] = (0, None)


_carried: dict[str, _Carry] = {}
_carried_lock = threading.Lock()


def _watermark(db: Session, tenant_id: str) -> tuple[int, Any]:
    n, newest = db.execute(select(func.count(), func.max(IncidentRow.updated_at)).where(IncidentRow.tenant_id == tenant_id, IncidentRow.status == "open")).one()
    return int(n), newest


def _dirty_ids(db: Session, tenant_id: str) -> set[str]:
    return set(db.execute(select(IncidentDirtyRow.alert_id).where(IncidentDirtyRow.tenant_id == tenant_id)).scalars())


def sizes_for(db: Session, tenant_id: str) -> SizeBound:
    """The size guard for one ``correlate_batch``. Inline mode: today's, built from the persisted incidents. Deferred: the carried one when it is still valid; with dirty marks it
    cannot vouch for, the tenant is drained first (inside this turn) so the persisted incidents are exact."""
    if not deferred():
        return SizeBound(open_component_lookup(db, tenant_id))
    dirty = _dirty_ids(db, tenant_id)
    if not dirty:
        carry = _Carry(None)  # nothing pending: the persisted incidents ARE the truth
    else:
        with _carried_lock:
            have = _carried.get(tenant_id)
        if have is not None and have.bound is not None and have.known == dirty and have.watermark == _watermark(db, tenant_id):
            carry = _Carry(have.bound.fork(), set(have.known), have.watermark)
        else:  # marks this process cannot vouch for (another consumer, the sync path, a restart) or an incident changed behind it: reconcile first
            _drain_in(db, tenant_id, force=True, limit=10**9)
            carry = _Carry(None)
    lookup = open_component_lookup(db, tenant_id)
    if carry.bound is None:
        carry.bound = SizeBound(lookup)
    else:
        carry.bound.rebind(lookup)
    db.info["tp_carry"] = (tenant_id, carry)
    return carry.bound


def commit_carry(info: dict[Any, Any]) -> None:
    """After the turn COMMITTED: what the size guard carries to the next turn, and the stage hits it buffered. (A failed turn never gets here, so a rolled-back link or event never
    reaches either.)"""
    pending, drop = info.pop("tp_hits_pending", None), info.pop("tp_hits_drop", None)
    if pending is not None or drop is not None:
        _apply_hits(pending, drop)
    got = info.pop("tp_carry_final", None)
    if got is None:
        return
    tenant_id, carry = got
    with _carried_lock:
        if carry is None:
            _carried.pop(tenant_id, None)
        else:
            _carried[tenant_id] = carry


# ------------------------------------------------------------------ stage hits buffered between a turn and its drain

_hits: dict[str, dict[str, list[Any]]] = {}  # tenant -> alert id -> the ``chain.EventHit`` of the events it gained since its last refresh (accept order)
_hit_count: dict[str, int] = {}
_hits_total = 0
_hits_lock = threading.Lock()


def _record_hits(db: Session, tenant_id: str, arrived: dict[str, list[Any]] | None) -> None:
    """Compute each accepted event's stage hit once, in the turn (pure and cheap: the per-event work a full scan does), and stage it; ``commit_carry`` buffers it once the turn
    COMMITTED. A drain then absorbs the hits into the stage cache without reading a single event (``StageCache.absorb_hits``)."""
    s = get_settings()
    if not arrived or s.incident_hits_per_process <= 0 or s.incident_hits_per_tenant <= 0:
        return
    from triagepilot.risk_engine.chain import event_hit  # type: ignore[import-not-found]

    db.info["tp_hits_pending"] = (tenant_id, {a: [event_hit(e) for e in evs] for a, evs in arrived.items() if evs})


def _stash_drop(db: Session, tenant_id: str, alert_ids: set[str]) -> None:
    """Alerts whose incident was just recomputed in this turn: their buffered hits are covered by the stage cache now and must not be applied again."""
    cur = db.info.get("tp_hits_drop")
    if cur is None:
        db.info["tp_hits_drop"] = (tenant_id, set(alert_ids))
    else:
        cur[1].update(alert_ids)


def _apply_hits(pending: tuple[str, dict[str, list[Any]]] | None, drop: tuple[str, set[str]] | None) -> None:
    from triagepilot_api.core import metrics

    global _hits_total
    s = get_settings()
    per_tenant, per_process = s.incident_hits_per_tenant, s.incident_hits_per_process
    dropped = 0
    with _hits_lock:
        if pending is not None:
            tenant_id, adds = pending
            tmap = _hits.setdefault(tenant_id, {})
            for a, hs in adds.items():
                tmap.setdefault(a, []).extend(hs)
                _hit_count[tenant_id] = _hit_count.get(tenant_id, 0) + len(hs)
                _hits_total += len(hs)
        if drop is not None:
            tenant_id, ids = drop
            tmap = _hits.get(tenant_id, {})
            for a in ids:
                gone = tmap.pop(a, None)
                if gone:
                    _hit_count[tenant_id] -= len(gone)
                    _hits_total -= len(gone)
        # bounds: an alert's buffer is trusted whole or not at all (a gap makes the digest fall back to the id list), so the OLDEST alerts' buffers go whole
        for tenant_id, tmap in list(_hits.items()):
            while tmap and _hit_count.get(tenant_id, 0) > per_tenant:
                gone = tmap.pop(next(iter(tmap)))
                _hit_count[tenant_id] -= len(gone)
                _hits_total -= len(gone)
                dropped += 1
        for tenant_id, tmap in list(_hits.items()):
            while tmap and _hits_total > per_process:
                gone = tmap.pop(next(iter(tmap)))
                _hit_count[tenant_id] -= len(gone)
                _hits_total -= len(gone)
                dropped += 1
        total = _hits_total
    metrics.INC_HITS.set(total)
    if dropped:
        metrics.INC_HITS_DROPPED.inc(dropped)


def _hits_snapshot(tenant_id: str) -> dict[str, list[Any]]:
    with _hits_lock:
        return {a: list(h) for a, h in _hits.get(tenant_id, {}).items()}


def reset(tenant_id: str | None = None) -> None:
    """Forget carried state (tests; a process that wants to start clean)."""
    global _hits_total
    with _carried_lock:
        if tenant_id is None:
            _carried.clear()
            _limit.clear()
            _ewma.clear()
        else:
            _carried.pop(tenant_id, None)
            _limit.pop(tenant_id, None)
            _ewma.pop(tenant_id, None)
    with _hits_lock:
        if tenant_id is None:
            _hits.clear()
            _hit_count.clear()
            _hits_total = 0
        else:
            _hits_total -= _hit_count.pop(tenant_id, 0)
            _hits.pop(tenant_id, None)


# ------------------------------------------------------------------ marking (the ingest turn)


def _insert(db: Session) -> Any:  # noqa: ANN401
    if db.get_bind().dialect.name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    return insert


def mark(db: Session, tenant_id: str, rows: list[tuple[str, bool, bool]], correlation_id: str) -> datetime:
    """Upsert one dirty mark per (alert id, link_changed, routine). An existing mark keeps its ``marked_at`` and ``correlation_id`` (the debounce and the lag cap run from the EARLIEST
    touch), ORs ``link_changed`` and ANDs ``routine``."""
    now = utcnow()
    if not rows:
        return now
    table = IncidentDirtyRow.__table__
    insert = _insert(db)
    for i in range(0, len(rows), _MARK_CHUNK):
        values = [dict(tenant_id=tenant_id, alert_id=a, marked_at=now, link_changed=lc, routine=r, correlation_id=(correlation_id or None) and correlation_id[:128], attempts=0, quarantined_at=None)
                  for a, lc, r in rows[i:i + _MARK_CHUNK]]
        stmt = insert(table).values(values)
        db.execute(stmt.on_conflict_do_update(index_elements=["tenant_id", "alert_id"], set_={
            "link_changed": or_(table.c.link_changed, stmt.excluded.link_changed), "routine": and_(table.c.routine, stmt.excluded.routine)}))
    return now


def after_turn(db: Session, tenant_id: str, touched: set[str], *, correlation_id: str, arrived: dict[str, list[Any]] | None = None) -> list[str]:
    """What the intake turn does where it used to call ``refresh_incidents``. Inline mode: exactly that. Deferred: alerts at an immediate priority are refreshed now (with their whole
    components); every other touched alert, and every alert whose link changed, is marked for the drain."""
    from triagepilot_api.core import metrics
    from triagepilot_api.detection.incidents import refresh_incidents

    if not deferred():
        return refresh_incidents(db, tenant_id, touched, correlation_id=correlation_id, batch_events=arrived)
    flagged = set(db.info.get(("tp_link_changed", tenant_id), ()))
    alerts = {a: db.get(AlertRow, a) for a in touched}  # (the session holds them: no query)
    immediate_prios = _immediate_priorities()
    immediate = {a for a, row in alerts.items() if row is not None and row.priority in immediate_prios}
    rows = [(a, a in flagged, row is not None and not row.attack_techniques and row.priority in ROUTINE_PRIORITIES) for a, row in alerts.items()]
    rows += [(a, True, False) for a in sorted(flagged - set(alerts))]  # a linked alert the batch did not touch: its component changed too (ordinary tier)
    marked_at = mark(db, tenant_id, rows, correlation_id)
    _record_hits(db, tenant_id, arrived)
    metrics.INC_SEEDS.labels("immediate").inc(len(immediate))
    metrics.INC_SEEDS.labels("deferred").inc(len(rows) - len(immediate))
    changed: list[str] = []
    cleared: set[str] = set()
    if immediate:
        covered: set[str] = set()
        changed = refresh_incidents(db, tenant_id, immediate, correlation_id=correlation_id, batch_events=arrived, covered=covered)
        _delete_marks(db, tenant_id, covered)  # (the marks of every alert whose component was just recomputed)
        _stash_drop(db, tenant_id, covered)  # (and their buffered hits: the stage cache holds those events now)
        cleared = covered
        done = utcnow()  # the immediate lane: marked and refreshed in the same turn
        for _ in immediate:
            metrics.INC_LAG.labels("immediate").observe(max(0.0, (done - marked_at).total_seconds()))
    carry = db.info.get("tp_carry")
    if carry is not None and carry[0] == tenant_id:
        state: _Carry = carry[1]
        state.known = (state.known | {r[0] for r in rows}) - cleared
        db.flush()
        state.watermark = _watermark(db, tenant_id)
        db.info["tp_carry_final"] = (tenant_id, state)
    return changed


def _delete_marks(db: Session, tenant_id: str, alert_ids: set[str]) -> None:
    ids = sorted(alert_ids)
    for i in range(0, len(ids), 400):
        db.execute(delete(IncidentDirtyRow).where(IncidentDirtyRow.tenant_id == tenant_id, IncidentDirtyRow.alert_id.in_(ids[i:i + 400])))


# ------------------------------------------------------------------ the drain


_limit: dict[str, int] = {}  # per tenant: how many marks the next drain turn takes (adapts to the turn's length)


# What the consumer can expect between two looks at a tenant: a chunk's wall time plus a drain turn's, as exponentially weighted averages (per tenant). A mark that is not drained NOW
# is only looked at again after that long, so "due" and "past the cap" are judged by age + that, not by age alone (checks happen at chunk boundaries: judging by age alone made a 6 s
# debounce a 7-9 s lag, and the lag budget does not allow that).
_ewma: dict[str, list[float]] = {}  # tenant -> [chunk wall, drain wall]
_ALPHA = 0.3


def _note(tenant_id: str, i: int, seconds: float) -> None:
    e = _ewma.setdefault(tenant_id, [0.0, 0.0])
    e[i] = seconds if e[i] == 0.0 else e[i] + _ALPHA * (seconds - e[i])


def note_chunk(tenant_id: str, seconds: float) -> None:
    """The consumer: one ingest chunk (read, normalize, write turn) took this long."""
    _note(tenant_id, 0, seconds)


def note_drain(tenant_id: str, seconds: float) -> None:
    _note(tenant_id, 1, seconds)


def expected_next_s(tenant_id: str) -> float:
    e = _ewma.get(tenant_id)
    return (e[0] + e[1]) if e else 0.0


def _is_due(ordinary_age: float | None, routine_age: float | None, ahead: float) -> bool:
    s = get_settings()
    return (ordinary_age is not None and ordinary_age + ahead >= s.incident_debounce_s) or (routine_age is not None and routine_age + ahead >= s.incident_debounce_routine_s)


@dataclass
class Status:
    backlog: int = 0
    oldest_age_s: float = 0.0
    due: bool = False
    quarantined: int = 0
    over_cap: bool = False  # the oldest mark would pass the lag cap before the next look (age + expected next look >= cap)


def _active(now: datetime) -> Any:  # noqa: ANN401
    """Marks that are queued: not quarantined, or quarantined for longer than the cool-down (they are put back)."""
    s = get_settings()
    return or_(IncidentDirtyRow.attempts < s.incident_quarantine_attempts, IncidentDirtyRow.quarantined_at <= now - timedelta(seconds=s.incident_quarantine_cooldown_s))


def check(tenant_id: str, now: datetime | None = None) -> Status:
    """One narrow read: how many marks, how old the oldest is, whether anything is due."""
    from triagepilot_api.core import metrics

    now = now or utcnow()
    s = get_settings()
    t = IncidentDirtyRow
    with tenant_session(tenant_id, read_only=True) as db:
        n, oldest, ordinary, routine = db.execute(select(func.count(), func.min(t.marked_at), func.min(case((t.routine.is_(False), t.marked_at))),
                                                   func.min(case((t.routine.is_(True), t.marked_at)))).where(t.tenant_id == tenant_id, _active(now))).one()
        quarantined = db.execute(select(func.count()).where(t.tenant_id == tenant_id, t.attempts >= s.incident_quarantine_attempts, ~_active(now))).scalar_one()
    age = max(0.0, (now - _aware(oldest)).total_seconds()) if oldest is not None else 0.0
    ahead = expected_next_s(tenant_id)
    ages = lambda t: None if t is None else max(0.0, (now - _aware(t)).total_seconds())  # noqa: E731
    due = _is_due(ages(ordinary), ages(routine), ahead)
    over_cap = oldest is not None and age + ahead >= s.incident_lag_cap_s
    metrics.INC_BACKLOG.set(int(n))
    metrics.INC_OLDEST.set(age)
    metrics.INC_QUARANTINED.set(int(quarantined))
    return Status(int(n), age, bool(due or over_cap), int(quarantined), bool(over_cap))


def _aware(t: datetime) -> datetime:
    return t if t.tzinfo is not None else t.replace(tzinfo=utcnow().tzinfo)


def maybe_drain(tenant_id: str) -> int:
    """The consumer's call after a chunk and on its idle tick: drain when something is due. Returns the marks drained."""
    if not deferred():
        return 0
    st = check(tenant_id)
    return drain(tenant_id, force=st.over_cap) if st.due else 0  # (the cap is judged at the END of a chunk too: past it everything is drained now)


def tick(tenant_id: str) -> bool:
    """The consumer's idle tick (and its tick for tenants it did not just write): drain what is due; True while the tenant still has marks."""
    if not deferred():
        return False
    st = check(tenant_id)
    if st.due:
        drain(tenant_id, force=st.over_cap)
        st = check(tenant_id)
    return st.backlog > 0


def before_chunk(tenant_id: str) -> int:
    """Backpressure: the oldest mark is past the lag cap, so drain it all BEFORE the next ingest chunk (intake slows rather than incidents going stale)."""
    from triagepilot_api.core import metrics

    if not deferred():
        return 0
    st = check(tenant_id)
    if not st.over_cap:
        return 0
    metrics.INC_BACKPRESSURE.inc()
    return drain(tenant_id, force=True)


def drain(tenant_id: str, force: bool = False) -> int:
    """Refresh turns until nothing is due (``force``: until nothing is dirty). Each turn is bounded (about ``incident_drain_budget_s``); due marks that remain are taken by the
    next turn at once. Returns the marks drained."""
    total = 0
    for _ in range(10_000):
        n = _drain_turn(tenant_id, force)
        if n <= 0:
            break
        total += n
    return total


def _drain_turn(tenant_id: str, force: bool, only: list[str] | None = None) -> int:
    from triagepilot_api.core import metrics
    from triagepilot_api.intake.async_intake import IntakeConsumer, write_turn

    s = get_settings()
    t0 = time.monotonic()
    chosen: list[str] = []
    try:
        with write_turn(tenant_id, float(s.intake_lock_wait_s), ingest=False) as db:
            n = _drain_in(db, tenant_id, force=force, limit=_limit.get(tenant_id, s.incident_drain_max_seeds), only=only, chosen=chosen)
    except Exception as e:  # noqa: BLE001
        if IntakeConsumer.transient(e):
            log.debug("incident drain for %s waits: %s", tenant_id, type(e).__name__)
            return 0
        metrics.INC_TOTAL.labels("failed").inc(max(1, len(chosen)))
        log.warning("incident drain for %s failed (%s): isolating the seed that fails", tenant_id, type(e).__name__)
        _isolate(tenant_id, chosen or None)
        return 0
    took = time.monotonic() - t0
    if n > 0:
        note_drain(tenant_id, took)
        metrics.INC_SECONDS.observe(took)
        _limit[tenant_id] = next_limit(_limit.get(tenant_id, s.incident_drain_max_seeds), n, took, s.incident_drain_budget_s, s.incident_drain_max_seeds)
    return n


def next_limit(cur: int, n: int, took: float, budget_s: float, max_seeds: int) -> int:
    """How many marks the next drain turn takes. A turn that ran over the budget is scaled by what it actually did (n seeds in ``took`` s), a little under (a part of every turn is
    fixed and does not shrink with the seed count), so it converges in a few turns however far the limit started from; the old step (a quarter off ``cur``) did not bind at all while
    ``cur`` was above the seeds actually pending. A turn that used the whole limit and was well under the budget grows it back."""
    if took > budget_s:
        return max(50, min(cur, int(n * budget_s / took * 0.9)))
    if n >= cur and took < 0.6 * budget_s:
        return min(max_seeds, int(cur * 1.5) + 1)
    return cur


def _drain_in(db: Session, tenant_id: str, *, force: bool, limit: int, only: list[str] | None = None, chosen: list[str] | None = None) -> int:
    """One drain inside an open turn: select the marks, recompute their components once, delete what was covered. Returns the marks drained (0: nothing due / nothing dirty)."""
    from triagepilot_api.core import metrics
    from triagepilot_api.detection.incidents import refresh_incidents

    s = get_settings()
    now = utcnow()
    cool = now - timedelta(seconds=s.incident_quarantine_cooldown_s)
    t = IncidentDirtyRow
    back = db.execute(update(t).where(t.tenant_id == tenant_id, t.attempts >= s.incident_quarantine_attempts, t.quarantined_at <= cool).values(attempts=0, quarantined_at=None)).rowcount
    if back:
        metrics.INC_TOTAL.labels("requeued").inc(back)
    q = select(t).where(t.tenant_id == tenant_id, t.attempts < s.incident_quarantine_attempts)
    if only is not None:
        q = q.where(t.alert_id.in_(only))
    rows = list(db.execute(q.order_by(t.marked_at, t.alert_id).limit(limit)).scalars())
    if not rows:
        return 0
    if not force and only is None:
        age = lambda r: max(0.0, (now - _aware(r.marked_at)).total_seconds())  # noqa: E731
        ord_ages = [age(r) for r in rows if not r.routine]
        rou_ages = [age(r) for r in rows if r.routine]
        if not _is_due(max(ord_ages) if ord_ages else None, max(rou_ages) if rou_ages else None, expected_next_s(tenant_id)):
            return 0
    seeds = {r.alert_id for r in rows}
    if chosen is not None:
        chosen.extend(sorted(seeds))
    flags = {r.alert_id for r in rows if r.link_changed}
    first = min(rows, key=lambda r: _aware(r.marked_at))
    covered: set[str] = set()
    refresh_incidents(db, tenant_id, seeds, correlation_id=first.correlation_id or "-", batch_events=None, link_flags=flags, covered=covered, batch_hits=_hits_snapshot(tenant_id) or None)
    _delete_marks(db, tenant_id, covered | seeds)
    _stash_drop(db, tenant_id, covered | seeds)
    db.flush()
    metrics.INC_TOTAL.labels("drained").inc(len(seeds))
    done = utcnow()  # (about the commit: what is left after the refresh is the delete and the commit)
    for r in rows:
        metrics.INC_LAG.labels("routine" if r.routine else "ordinary").observe(max(0.0, (done - _aware(r.marked_at)).total_seconds()))
    remaining = _dirty_ids(db, tenant_id)
    carry = db.info.get("tp_carry")  # (a drain inside a correlating turn: that turn's own carried state)
    if carry is not None and carry[0] == tenant_id:
        db.info["tp_carry_final"] = (tenant_id, None)  # the base is exact now: nothing to carry
    else:
        with _carried_lock:
            have = _carried.get(tenant_id)
        keep = None
        if remaining and have is not None and have.bound is not None and have.known - (covered | seeds) == remaining:
            # a partial drain: the undrained marks still need the links the carried union-find holds. Its base moved only for the drained components, which it already counts the same.
            keep = _Carry(have.bound, set(remaining), _watermark(db, tenant_id))
        db.info["tp_carry_final"] = (tenant_id, keep)
    return len(seeds)


def _isolate(tenant_id: str, seeds: list[str] | None) -> None:
    """A drain turn failed (rolled back). Bisect the marks it took so the failing seed is found without blocking the others; a seed that fails alone is counted against its attempts."""
    from triagepilot_api.core import metrics
    from triagepilot_api.intake.async_intake import IntakeConsumer, write_turn

    s = get_settings()
    if seeds is None:  # failed before it had chosen: nothing to isolate; the next tick retries
        return
    if not seeds:
        return
    try:
        with write_turn(tenant_id, float(s.intake_lock_wait_s), ingest=False) as db:
            _drain_in(db, tenant_id, force=True, limit=len(seeds), only=seeds)
        return
    except Exception as e:  # noqa: BLE001
        if IntakeConsumer.transient(e):
            return
        failure = type(e).__name__
    if len(seeds) > 1:
        mid = len(seeds) // 2
        _isolate(tenant_id, seeds[:mid])
        _isolate(tenant_id, seeds[mid:])
        return
    now = utcnow()
    with tenant_session(tenant_id) as db:
        row = db.get(IncidentDirtyRow, (tenant_id, seeds[0]))
        if row is None:
            return
        row.attempts += 1
        if row.attempts >= s.incident_quarantine_attempts:
            row.quarantined_at = now
            metrics.INC_TOTAL.labels("quarantined").inc()
            log.error("incident refresh quarantined alert %s of tenant %s after %s failures (%s): its incident stays stale for %.0f s", seeds[0], tenant_id, row.attempts, failure,
                      s.incident_quarantine_cooldown_s)


def sweep_stale(now: datetime | None = None, *, leader: bool = True) -> int:
    """The safety net: a tenant whose oldest mark is past TWICE the lag cap has no live consumer draining it (it died, was rebalanced away, or the tenant went quiet before its last
    drain). The sweep leader drains it under the same tenant turn."""
    from triagepilot_api.db.base import system_session
    from triagepilot_api.db.models import TenantRow
    from triagepilot_api.trust import leases

    s = get_settings()
    if not deferred() or (leader and not leases.try_acquire("incident-refresh-sweeper", ttl_s=max(30.0, s.incident_lag_cap_s * 4))):
        return 0
    now = now or utcnow()
    with system_session() as sdb:
        tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())
    drained = 0
    for tid in tenants:
        try:
            if check(tid, now).oldest_age_s > 2 * s.incident_lag_cap_s:
                drained += drain(tid, force=True)
        except Exception:  # noqa: BLE001
            log.warning("incident refresh sweep of %s failed", tid, exc_info=True)
    return drained
