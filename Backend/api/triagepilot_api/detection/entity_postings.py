"""The entity posting table (``alert_entities``): which alerts hold which entity, so correlation finds its candidates with an indexed lookup instead of reading the tenant's
5000 most recent alerts and rebuilding an index over them on every write chunk.

One row per (alert, kind, value): kind is one letter (h host, u user, i ip, d domain, x file hash, t ATT&CK technique) and the value is normalized exactly like the correlation
facts (``pipeline._facts``: lowercase, except ip and technique), so the rows ARE the entity sets the rules see. Rows are written inside the intake transaction: a new alert inserts
its rows, a repeat inserts only the entities / techniques it newly adds (ON CONFLICT DO NOTHING), and one ``executemany`` per chunk keeps first_seen / last_seen current for the
touched alerts. Nothing else writes an alert's entities or techniques and no code deletes alerts.

Reads (``candidate_rows``): per kind, the most recent ``ROWS_PER_KEY`` + 1 holders of each wanted value inside the batch's window, from the (tenant, kind, value, last_seen)
index: O(wanted values x 301), however large the tenant's history is.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from sqlalchemy import Text, bindparam, func, select, true, update
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session

from triagepilot.correlation import AlertFacts
from triagepilot_api.db.models import AlertEntityRow, AlertRow

KIND = {"host": "h", "user": "u", "ip": "i", "domain": "d", "file_hash": "x"}
ROWS_PER_KEY = 301  # K (100, the fan-out cap) + 1 is enough to decide a hub; 300 is the candidate cap
_IN = 400
Key = tuple[str, str]


def keys_for(entities: Iterable[dict[str, Any]], techniques: Iterable[str]) -> set[Key]:
    """The posting keys of an alert's entities (dicts, as stored) and techniques."""
    out: set[Key] = set()
    for e in entities:
        k = KIND.get(e["kind"])
        if k:
            out.add((k, e["value"] if k == "i" else e["value"].lower()))
    for t in techniques:
        out.add(("t", t))
    return out


def note_new(db: Session, alert: AlertRow, keys: Iterable[Key]) -> None:
    """Remember rows to insert at the next ``flush`` (the alert object supplies first_seen / last_seen then)."""
    new = db.info.setdefault("tp_posting_new", [])
    new.extend((alert, k) for k in keys)


def note_touched(db: Session, alert: AlertRow) -> None:
    db.info.setdefault("tp_posting_touch", {})[alert.id] = alert


def flush(db: Session) -> None:
    """Write what ``note_new`` / ``note_touched`` collected. Call after the session has flushed the alerts themselves."""
    new: list[tuple[AlertRow, Key]] = db.info.pop("tp_posting_new", [])
    touched: dict[str, AlertRow] = db.info.pop("tp_posting_touch", {})
    if new:
        rows = [dict(tenant_id=a.tenant_id, alert_id=a.id, kind=k, value=v[:300], first_seen=a.first_seen, last_seen=a.last_seen) for a, (k, v) in new]
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        else:
            from sqlalchemy.dialects.sqlite import insert
        for i in range(0, len(rows), 2000):
            db.execute(insert(AlertEntityRow).values(rows[i:i + 2000]).on_conflict_do_nothing())
    stale = list(touched.values())  # (an alert that gained rows just now still has OLDER rows whose times moved: every touched alert is updated)
    if stale:
        t = AlertEntityRow.__table__
        stmt = update(t).where(t.c.tenant_id == bindparam("t_id"), t.c.alert_id == bindparam("a_id")).values(first_seen=bindparam("f_new"), last_seen=bindparam("l_new"))
        db.execute(stmt, [dict(t_id=a.tenant_id, a_id=a.id, f_new=a.first_seen, l_new=a.last_seen) for a in stale])  # ONE executemany for the chunk's touched alerts


def candidate_rows(db: Session, tenant_id: str, keys: Iterable[Key], lo: datetime, hi: datetime, limit: int = ROWS_PER_KEY) -> dict[Key, list[tuple[str, datetime, datetime]]]:
    """For each wanted (kind, value): up to ``limit`` holders (alert id, first_seen, last_seen), most recent first, whose alert overlaps [lo, hi]."""
    by_kind: dict[str, list[str]] = defaultdict(list)
    for k, v in keys:
        by_kind[k].append(v)
    out: dict[Key, list[tuple[str, datetime, datetime]]] = defaultdict(list)
    rows_of = _lateral_rows if db.get_bind().dialect.name == "postgresql" else _window_rows
    for kind, values in by_kind.items():
        values = sorted(values)
        for i in range(0, len(values), _IN):
            for value, aid, fs, ls in rows_of(db, tenant_id, kind, values[i:i + _IN], lo, hi, limit):
                out[(kind, value)].append((aid, fs, ls))
    return out


def _window_rows(db: Session, tenant_id: str, kind: str, values: list[str], lo: datetime, hi: datetime, limit: int) -> list[tuple[str, str, datetime, datetime]]:
    """(value, alert id, first_seen, last_seen) of the ``limit`` most recent holders of each value: a row_number per value. Portable, but the database ranks EVERY in-window row of
    the values before it cuts, so it grows with the holders' number (SQLite has no LATERAL)."""
    rn = func.row_number().over(partition_by=AlertEntityRow.value, order_by=(AlertEntityRow.last_seen.desc(), AlertEntityRow.alert_id)).label("rn")
    sub = select(AlertEntityRow.value, AlertEntityRow.alert_id, AlertEntityRow.first_seen, AlertEntityRow.last_seen, rn).where(
        AlertEntityRow.tenant_id == tenant_id, AlertEntityRow.kind == kind, AlertEntityRow.value.in_(values), AlertEntityRow.last_seen >= lo, AlertEntityRow.first_seen <= hi).subquery()
    return [(v, aid, fs, ls) for v, aid, fs, ls, _n in db.execute(select(sub).where(sub.c.rn <= limit).order_by(sub.c.value, sub.c.rn))]


def _lateral_rows(db: Session, tenant_id: str, kind: str, values: list[str], lo: datetime, hi: datetime, limit: int) -> list[tuple[str, str, datetime, datetime]]:
    """The same rows on Postgres, per value a LATERAL ... ORDER BY last_seen DESC LIMIT: a backward scan of the (tenant, kind, value, last_seen) index that stops after ``limit``
    rows, so a value with 20 000 holders costs the same as one with 300 (EXPLAIN ANALYZE at 20k alerts per tenant: 2x less time per chunk than the window form, and it no longer grows)."""
    t = AlertEntityRow.__table__
    wanted = func.unnest(bindparam("vals", values, type_=ARRAY(Text))).table_valued("value").render_derived(name="wanted")  # unnest(...) AS wanted(value)
    top = select(t.c.alert_id, t.c.first_seen, t.c.last_seen).where(
        t.c.tenant_id == tenant_id, t.c.kind == kind, t.c.value == wanted.c.value, t.c.last_seen >= lo, t.c.first_seen <= hi).order_by(t.c.last_seen.desc(), t.c.alert_id).limit(limit).lateral("top")
    stmt = select(wanted.c.value, top.c.alert_id, top.c.first_seen, top.c.last_seen).select_from(wanted.join(top, true())).order_by(wanted.c.value, top.c.last_seen.desc(), top.c.alert_id)
    return [(v, aid, fs, ls) for v, aid, fs, ls in db.execute(stmt)]


def hub_counts(db: Session, tenant_id: str, kind: str, probes: list[tuple[str, datetime, datetime]], limit: int) -> dict[str, int]:
    """For each (value, first_lo, first_hi): how many holders of the entity have a first_seen inside [first_lo, first_hi], counted only up to ``limit``. One integer per value comes
    back, however many holders there are: the hub question ("more than K?") without fetching a single holder row. Postgres: one ``unnest`` + LATERAL ... LIMIT query; elsewhere
    one bounded count per value."""
    out: dict[str, int] = {}
    if not probes:
        return out
    t = AlertEntityRow.__table__
    if db.get_bind().dialect.name == "postgresql":
        from sqlalchemy import text

        for i in range(0, len(probes), 2000):
            part = probes[i:i + 2000]
            rows = db.execute(text(
                "SELECT w.v, (SELECT count(*) FROM (SELECT 1 FROM alert_entities e WHERE e.tenant_id = :t AND e.kind = :k AND e.value = w.v AND e.last_seen >= w.lo "
                "AND e.first_seen >= w.lo AND e.first_seen <= w.hi LIMIT :lim) c) FROM unnest(CAST(:vals AS text[]), CAST(:los AS timestamptz[]), CAST(:his AS timestamptz[])) AS w(v, lo, hi)"),
                dict(t=tenant_id, k=kind, lim=limit, vals=[p[0] for p in part], los=[p[1] for p in part], his=[p[2] for p in part]))
            out.update({v: int(n) for v, n in rows})
        return out
    for value, lo, hi in probes:
        sub = select(1).select_from(t).where(t.c.tenant_id == tenant_id, t.c.kind == kind, t.c.value == value, t.c.last_seen >= lo, t.c.first_seen >= lo, t.c.first_seen <= hi).limit(limit).subquery()
        out[value] = int(db.execute(select(func.count()).select_from(sub)).scalar_one())
    return out


def count_in_window(db: Session, tenant_id: str, key: Key, first_lo: datetime, first_hi: datetime) -> int:
    """Exact number of holders of one entity whose alert first_seen lies in [first_lo, first_hi]: the hub definition, asked when the capped list cannot answer."""
    kind, value = key
    return int(db.execute(select(func.count()).select_from(AlertEntityRow).where(
        AlertEntityRow.tenant_id == tenant_id, AlertEntityRow.kind == kind, AlertEntityRow.value == value, AlertEntityRow.first_seen >= first_lo, AlertEntityRow.first_seen <= first_hi)).scalar_one())


def integrity_gap(db: Session, tenant_id: str) -> int:
    """Alerts of the tenant with NO posting rows (they would never be a correlation candidate): alerts written by direct SQL instead of the pipeline. Fix with ``backfill``."""
    from sqlalchemy import exists

    return int(db.execute(select(func.count()).select_from(AlertRow).where(
        AlertRow.tenant_id == tenant_id, ~exists().where(AlertEntityRow.tenant_id == AlertRow.tenant_id, AlertEntityRow.alert_id == AlertRow.id))).scalar_one())


def backfill(db: Session, tenant_id: str, *, only_missing: bool = True) -> int:
    """(Re)build the posting rows of a tenant's alerts (all, or only those with none): for scripts and imports that write alerts without the pipeline. Returns rows inserted."""
    q = select(AlertRow).where(AlertRow.tenant_id == tenant_id)
    if only_missing:
        from sqlalchemy import exists

        q = q.where(~exists().where(AlertEntityRow.tenant_id == AlertRow.tenant_id, AlertEntityRow.alert_id == AlertRow.id))
    n = 0
    last = ""
    while True:
        rows = list(db.execute(q.where(AlertRow.id > last).order_by(AlertRow.id).limit(2000)).scalars())
        if not rows:
            return n
        last = rows[-1].id
        for a in rows:
            keys = keys_for(a.entities, a.attack_techniques)
            note_new(db, a, keys)
            n += len(keys)
        flush(db)


def load_facts(db: Session, tenant_id: str, ids: Iterable[str], to_facts: Any) -> dict[str, AlertFacts]:  # noqa: ANN401
    """Correlation facts of the given alerts: only the columns the rules read."""
    wanted = sorted(set(ids))
    out: dict[str, AlertFacts] = {}
    for i in range(0, len(wanted), _IN):
        for r in db.execute(select(AlertRow.id, AlertRow.tenant_id, AlertRow.first_seen, AlertRow.last_seen, AlertRow.entities, AlertRow.attack_techniques, AlertRow.fingerprint).where(
                AlertRow.tenant_id == tenant_id, AlertRow.id.in_(wanted[i:i + _IN]))):
            out[r.id] = to_facts(r)
    return out
