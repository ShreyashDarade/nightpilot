"""Threat hunting over normalized events (spec 4.12, FR-018).

Bounds (enforced here, never trusted from the caller): window <= 30 days, <= 500 returned rows, <= 10 s of
scanning, <= 20k candidate rows scanned. The tenant filter is always applied in SQL; ``text`` and all filter
values are bind parameters / exact comparisons and never an authorization filter. Executions are stored with
their resolved query, fingerprint, window and event ids so they can be re-read (never re-run) and exported.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import String, Text, and_, bindparam, select, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from triagepilot.telemetry import canonical_json, new_id, utcnow
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.serializers import event_out
from triagepilot_api.db.models import EvidenceRow, HuntExecutionRow, NormalizedEventRow
from triagepilot_api.detection.search_index import searcher
from triagepilot_schemas import (
    HuntExecution,
    HuntFilters,
    HuntGroup,
    HuntQuery,
    HuntResult,
    NormalizedEvent,
)

log = logging.getLogger("triagepilot.hunting")
MAX_WINDOW = timedelta(days=30)
MAX_ROWS = 500
MAX_SECONDS = 10.0
MAX_SCAN = 20_000
_PARAM = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_REL = re.compile(r"^(\d{1,3})([hd])$")


def parse_relative(value: str) -> timedelta:
    m = _REL.match(value.strip().lower())
    if not m:
        raise ApiError("VALIDATION_ERROR", "window_relative must look like '24h' or '7d'")
    delta = timedelta(hours=int(m.group(1))) if m.group(2) == "h" else timedelta(days=int(m.group(1)))
    if delta <= timedelta(0) or delta > MAX_WINDOW:
        raise ApiError("VALIDATION_ERROR", "window_relative must be between 1h and 30d")
    return delta


def validate_window(q: HuntQuery) -> None:
    if q.window_to <= q.window_from:
        raise ApiError("VALIDATION_ERROR", "window_to must be after window_from")
    if q.window_to - q.window_from > MAX_WINDOW:
        raise ApiError("VALIDATION_ERROR", "hunt window must not exceed 30 days")


def _substitute(value: Any, params: dict[str, str]) -> Any:
    if not isinstance(value, str):
        return value

    def repl(m: re.Match[str]) -> str:
        name = m.group(1)
        if name not in params:
            raise ApiError("VALIDATION_ERROR", f"missing value for parameter '{name}'")
        return params[name]

    return _PARAM.sub(repl, value)


def referenced_params(q: HuntQuery) -> set[str]:
    names: set[str] = set()
    for v in [*q.filters.model_dump().values(), q.text]:
        if isinstance(v, str):
            names |= set(_PARAM.findall(v))
    return names


def resolve_query(q: HuntQuery, params: dict[str, str], window_relative: str | None, now: datetime) -> HuntQuery:
    """Substitute {{params}} and apply a relative window. Returns a fully resolved, validated query."""
    f = {k: _substitute(v, params) for k, v in q.filters.model_dump().items()}
    text = _substitute(q.text, params)
    wf, wt = q.window_from, q.window_to
    if window_relative:
        wt, wf = now, now - parse_relative(window_relative)
    resolved = HuntQuery(filters=HuntFilters(**f), text=text or None, window_from=wf, window_to=wt, group_by=q.group_by, limit=q.limit)
    validate_window(resolved)
    return resolved


def fingerprint(q: HuntQuery) -> str:
    return hashlib.sha256(canonical_json(q.model_dump(mode="json")).encode()).hexdigest()


def _like(v: str) -> str:
    return "%" + v.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _matches(row: NormalizedEventRow, f: HuntFilters) -> bool:
    ents = row.entities
    if f.technique and not any(t.upper().startswith(f.technique.upper()) for t in row.attack_techniques):
        return False
    if f.host and not any(e["kind"] == "host" and e["value"].lower() == f.host.lower() for e in ents):
        return False
    if f.user and not any(e["kind"] == "user" and e["value"].lower() == f.user.lower() for e in ents):
        return False
    if f.ip and not any(e["kind"] == "ip" and e["value"] == f.ip for e in ents):
        return False
    return not (f.entity and not any(e["value"].lower() == f.entity.lower() for e in ents))


def _group_key(row: NormalizedEventRow, group_by: str) -> list[str]:
    if group_by == "event_type":
        return [row.event_type]
    if group_by == "technique":
        return list(row.attack_techniques) or ["(none)"]
    kind = {"host": "host", "user": "user", "ip": "ip"}[group_by]
    vals = sorted({e["value"] for e in row.entities if e["kind"] == kind})
    return vals or ["(none)"]


def _candidate_terms(f: HuntFilters, q: HuntQuery) -> list[str]:
    return [t for t in (f.technique, f.host, f.user, f.ip, f.entity, q.text) if t]


def execute_query(db: Session, tenant_id: str, q: HuntQuery) -> dict[str, Any]:
    """Run a resolved query. Pure read; returns matched rows (<= limit), totals, groups and scan stats.

    The candidate set is the newest ``MAX_SCAN`` events of the window that pass the cheap filters (tenant, window, event type, source, free text). On Postgres the exact entity
    filters, the counting and the grouping then run INSIDE the database over that capped set: the 20,000 rows never travel to Python (that transfer, the JSON decoding of four
    columns per row and the ORM hydration were 90% of a hunt's 1.5 s, and held the GIL against every other request of the process). Other databases (SQLite in dev/tests)
    run the same logic in Python over only the columns it needs. Both give the same answer (a test compares them)."""
    started = time.monotonic()
    terms = _candidate_terms(q.filters, q)
    ids = searcher().match_ids(tenant_id, "event", terms, since=q.window_from, until=q.window_to, cap=MAX_SCAN) if terms else None
    if db.get_bind().dialect.name == "postgresql":
        out = _execute_pg(db, tenant_id, q, terms, ids, started)
    else:
        out = _execute_python(db, tenant_id, q, terms, ids, started)
    out["duration_ms"] = int((time.monotonic() - started) * 1000)
    return out


def _load_rows(db: Session, tenant_id: str, ids: list[str]) -> list[NormalizedEventRow]:
    """The (at most ``limit``) matched events as full rows, in the order of ``ids``."""
    if not ids:
        return []
    by_id = {r.id: r for r in db.execute(select(NormalizedEventRow).where(NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.id.in_(ids))).scalars()}
    return [by_id[i] for i in ids if i in by_id]


def _execute_python(db: Session, tenant_id: str, q: HuntQuery, terms: list[str], ids: list[str] | None, started: float) -> dict[str, Any]:
    f = q.filters
    cols = (NormalizedEventRow.id, NormalizedEventRow.event_time, NormalizedEventRow.event_type, NormalizedEventRow.entities, NormalizedEventRow.attack_techniques)
    stmt = select(*cols).where(
        NormalizedEventRow.tenant_id == tenant_id,  # server-side tenant filter, always
        and_(NormalizedEventRow.event_time >= q.window_from, NormalizedEventRow.event_time <= q.window_to),
    )
    if f.event_type:
        stmt = stmt.where(NormalizedEventRow.event_type == f.event_type)
    if f.source:
        stmt = stmt.where(NormalizedEventRow.source == f.source)
    if ids is not None:  # the search backend (Elasticsearch) found the candidates; the exact checks below still run on the rows
        stmt = stmt.where(NormalizedEventRow.id.in_(ids))
    else:
        for term in terms:
            stmt = stmt.where(NormalizedEventRow.search_text.like(_like(term), escape="\\"))
    stmt = stmt.order_by(NormalizedEventRow.event_time.desc(), NormalizedEventRow.id)

    matched_ids: list[str] = []
    groups: dict[str, dict[str, Any]] = defaultdict(lambda: {"count": 0, "first": None, "last": None})
    scanned, total, timed_out = 0, 0, False
    for row in db.execute(stmt.limit(MAX_SCAN).execution_options(yield_per=2000)):
        scanned += 1
        if _matches(row, f):
            total += 1
            if len(matched_ids) < q.limit:
                matched_ids.append(row.id)
            if q.group_by != "none":
                for key in _group_key(row, q.group_by):
                    g = groups[key]
                    g["count"] += 1
                    g["first"] = row.event_time if g["first"] is None else min(g["first"], row.event_time)
                    g["last"] = row.event_time if g["last"] is None else max(g["last"], row.event_time)
        if scanned % 500 == 0 and time.monotonic() - started > MAX_SECONDS:
            timed_out = True
            break
    matched = _load_rows(db, tenant_id, matched_ids)
    truncated = total > len(matched) or timed_out or scanned >= MAX_SCAN
    ordered = sorted(groups.items(), key=lambda kv: (-kv[1]["count"], kv[0]))[:200]
    return {
        "rows": matched, "total": total, "truncated": truncated, "rows_scanned": scanned,
        "groups": [HuntGroup(key=k, count=v["count"], first_seen=v["first"], last_seen=v["last"]) for k, v in ordered],
    }


def _escape_like(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


ENTITY_IDS_FN = "tp_event_ids"  # migration 0053: SECURITY DEFINER, (tenant, values text[], from, to, limit) -> event ids, newest first
USE_ENTITY_IDS = True  # False = the old substring candidate scan (kept so a test can compare the two on the same data)
MIN_STATEMENT_MS = 500
TOO_SLOW = (f"This hunt could not finish within {int(MAX_SECONDS)} seconds. A filter that matches few events cannot be found quickly in a tenant this large: "
            "narrow the time window (for example to 24 hours) or add an event type or source filter.")


def _execute_pg(db: Session, tenant_id: str, q: HuntQuery, terms: list[str], ids: list[str] | None, started: float | None = None) -> dict[str, Any]:
    """PostgreSQL path. The three statements (count, ids, groups) each re-scan the candidate CTE, and for the API role (row level security) a LIKE filter cannot use the trigram index, so a
    filter that matches few events walks the whole window. The scan budget is MAX_SECONDS for the hunt as a whole, as on the Python path: each statement gets what is left of it as its
    ``statement_timeout`` (never less than MIN_STATEMENT_MS), and a cancelled statement answers 422 HUNT_TOO_BROAD with the reason and what to change, instead of the 30 s default timeout and a bare 503 'busy'."""
    started = time.monotonic() if started is None else started
    f = q.filters
    params: dict[str, Any] = {"t": tenant_id, "a": q.window_from, "b": q.window_to, "cap": MAX_SCAN, "lim": q.limit}
    where = ["tenant_id = :t", "event_time >= :a", "event_time <= :b"]
    if f.event_type:
        where.append("event_type = :et")
        params["et"] = f.event_type
    if f.source:
        where.append("source = :src")
        params["src"] = f.source
    entity_vals = [v for v in (f.host, f.user, f.ip, f.entity) if v]  # exact entity values: found through the entity index (migration 0053), not by a substring scan
    use_fn = ids is None and USE_ENTITY_IDS and bool(entity_vals)
    if ids is not None:
        where.append("id IN :ids")
    else:
        if use_fn:  # the candidates that hold ALL the values, newest first, at most MAX_SCAN: a superset of the true matches, the exact checks below still run on them
            where.append(f"id IN (SELECT id FROM {ENTITY_IDS_FN}(:t, CAST(:ev AS text[]), :a, :b, :cap))")
            params["ev"] = entity_vals
            like_terms = [t for t in (f.technique, q.text) if t]
        else:
            like_terms = terms
        for i, term in enumerate(like_terms):
            where.append(f"search_text LIKE :s{i} ESCAPE '\\'")
            params[f"s{i}"] = _like(term)
    cte = ("WITH e AS (SELECT id, event_time, event_type, entities, attack_techniques FROM normalized_events WHERE " + " AND ".join(where)
           + " ORDER BY event_time DESC, id LIMIT :cap)")
    match = ["TRUE"]  # the exact checks (_matches, in SQL): entity kind + value, technique prefix
    if f.technique:
        match.append("EXISTS (SELECT 1 FROM jsonb_array_elements_text(e.attack_techniques) t(v) WHERE upper(t.v) LIKE :tech ESCAPE '\\')")
        params["tech"] = _escape_like(f.technique.upper()) + "%"
    for name, kind, val in (("host", "host", f.host), ("user", "user", f.user)):
        if val:
            match.append(f"EXISTS (SELECT 1 FROM jsonb_array_elements(e.entities) x WHERE x->>'kind' = :{name}_k AND lower(x->>'value') = lower(:{name}_v))")
            params[f"{name}_k"], params[f"{name}_v"] = kind, val
    if f.ip:
        match.append("EXISTS (SELECT 1 FROM jsonb_array_elements(e.entities) x WHERE x->>'kind' = 'ip' AND x->>'value' = :ip_v)")
        params["ip_v"] = f.ip
    if f.entity:
        match.append("EXISTS (SELECT 1 FROM jsonb_array_elements(e.entities) x WHERE lower(x->>'value') = lower(:ent_v))")
        params["ent_v"] = f.entity
    cond = " AND ".join(match)

    def run(sql: str) -> Any:  # noqa: ANN401
        full = cte + " " + sql
        stmt = text(full).bindparams(*[bindparam(k, value=v, type_=ARRAY(Text)) if k == "ev" else bindparam(k, value=v) for k, v in params.items() if f":{k}" in full and k != "ids"])
        if ids is not None and ":ids" in full:
            stmt = stmt.bindparams(bindparam("ids", value=ids, expanding=True, type_=String))  # typed: an EMPTY list renders CAST(NULL AS VARCHAR); untyped it is INTEGER and PostgreSQL refuses varchar = integer
        budget_ms = max(MIN_STATEMENT_MS, int((MAX_SECONDS - (time.monotonic() - started)) * 1000))
        db.execute(text(f"SET LOCAL statement_timeout = {budget_ms}"))  # an int we computed: nothing from the caller
        try:
            return db.execute(stmt)
        except DBAPIError as exc:
            state = getattr(exc.orig, "sqlstate", getattr(exc.orig, "pgcode", None))
            if state == "57014":  # query_canceled: the statement timeout above
                raise ApiError("HUNT_TOO_BROAD", TOO_SLOW) from exc  # 422: the request is valid but too broad for the scan budget
            if state == "42501" and use_fn:  # insufficient_privilege: EXECUTE on the function was not granted to the application role
                log.error("hunt: the application database role may not execute %s (migration 0053 grants it to triagepilot_app; was that role missing when it ran?): %s", ENTITY_IDS_FN, exc.orig)
                raise ApiError("INTERNAL_ERROR", "Hunts with an entity filter are not set up on this database: ask an administrator to run the application-role setup (migration 0053 grant)", status=500) from exc
            raise

    scanned, total = run(f"SELECT count(*), count(*) FILTER (WHERE {cond}) FROM e").one()
    matched_ids = [r[0] for r in run(f"SELECT id FROM e WHERE {cond} ORDER BY event_time DESC, id LIMIT :lim")]
    groups: list[HuntGroup] = []
    if q.group_by != "none" and total:
        if q.group_by == "event_type":
            key, join = "e.event_type", ""
        elif q.group_by == "technique":
            key, join = "coalesce(h.v, '(none)')", "LEFT JOIN LATERAL (SELECT t.v FROM jsonb_array_elements_text(e.attack_techniques) t(v)) h ON true"
        else:
            key = "coalesce(h.v, '(none)')"
            join = "LEFT JOIN LATERAL (SELECT DISTINCT x->>'value' AS v FROM jsonb_array_elements(e.entities) x WHERE x->>'kind' = :gk) h ON true"
            params["gk"] = q.group_by
        sql = (f"SELECT g.k, g.n, g.f, g.l FROM (SELECT {key} AS k, count(*) AS n, min(e.event_time) AS f, max(e.event_time) AS l FROM e {join} WHERE {cond} GROUP BY 1) g "
               f"ORDER BY g.n DESC, g.k COLLATE \"C\" LIMIT 200")
        for k, n, first, last in run(sql):
            groups.append(HuntGroup(key=k, count=n, first_seen=first, last_seen=last))
    truncated = total > len(matched_ids) or scanned >= MAX_SCAN
    if use_fn and not truncated and (f.event_type or f.source or f.technique or q.text):
        # The entity index returned at most MAX_SCAN candidates BEFORE the other cheap filters narrowed them: when it returned that many, there may be more candidates than were looked at.
        capped = run(f"SELECT count(*) FROM {ENTITY_IDS_FN}(:t, CAST(:ev AS text[]), :a, :b, :cap)").scalar_one() >= MAX_SCAN
        truncated = truncated or capped
    db.execute(text("RESET statement_timeout"))  # the hunt's budget must not shorten the rest of the request (loading the rows, recording the execution): back to the connection's default
    matched = _load_rows(db, tenant_id, matched_ids)
    return {"rows": matched, "total": total, "truncated": truncated or total > len(matched), "rows_scanned": scanned, "groups": groups}


def record_execution(
    db: Session, *, tenant_id: str, user_id: str, query: HuntQuery, outcome: dict[str, Any], hunt_id: str | None = None,
    hunt_version: int | None = None,
) -> HuntExecutionRow:
    rows: list[NormalizedEventRow] = outcome["rows"]
    row = HuntExecutionRow(
        id=new_id("hex"), tenant_id=tenant_id, hunt_id=hunt_id, hunt_version=hunt_version, query=query.model_dump(mode="json"),
        query_fingerprint=fingerprint(query), executed_by=user_id, executed_at=utcnow(), total=outcome["total"],
        truncated=outcome["truncated"], duration_ms=outcome["duration_ms"], rows_scanned=outcome["rows_scanned"],
        groups=[g.model_dump(mode="json") for g in outcome["groups"]], event_ids=[r.id for r in rows],
        related_alert_ids=sorted({r.alert_id for r in rows if r.alert_id}),
    )
    db.add(row)
    db.flush()
    return row


def event_alert_map(db: Session, tenant_id: str, event_ids: list[str]) -> dict[str, list[str]]:
    """event id -> alert ids, read from the stored events (tenant filtered). Events with no alert are omitted."""
    if not event_ids:
        return {}
    rows = db.execute(select(NormalizedEventRow.id, NormalizedEventRow.alert_id).where(
        NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.id.in_(event_ids),
        NormalizedEventRow.alert_id.is_not(None))).all()
    return {eid: [aid] for eid, aid in rows}


def execution_out(r: HuntExecutionRow, db: Session | None = None) -> HuntExecution:
    """`db` is given where per-row alert links are wanted (single result / export); list views skip the lookup."""
    return HuntExecution(
        id=r.id, tenant_id=r.tenant_id, hunt_id=r.hunt_id, hunt_version=r.hunt_version, query=HuntQuery(**r.query),
        query_fingerprint=r.query_fingerprint, executed_by=r.executed_by, executed_at=r.executed_at, total=r.total,
        truncated=r.truncated, duration_ms=r.duration_ms, rows_scanned=r.rows_scanned,
        groups=[HuntGroup(**g) for g in r.groups], event_ids=list(r.event_ids), related_alert_ids=list(r.related_alert_ids),
        event_alert_ids=event_alert_map(db, r.tenant_id, list(r.event_ids)) if db is not None else {},
    )


def read_events(db: Session, tenant_id: str, event_ids: list[str]) -> list[NormalizedEvent]:
    """Re-read stored event ids (tenant filtered); events that no longer exist are simply absent."""
    if not event_ids:
        return []
    rows = {r.id: r for r in db.execute(select(NormalizedEventRow).where(
        NormalizedEventRow.tenant_id == tenant_id, NormalizedEventRow.id.in_(event_ids))).scalars()}
    return [event_out(rows[i]) for i in event_ids if i in rows]


def result_out(db: Session, r: HuntExecutionRow) -> HuntResult:
    return HuntResult(**execution_out(r, db).model_dump(), events=read_events(db, r.tenant_id, list(r.event_ids)))


def event_hashes(db: Session, tenant_id: str, event_ids: list[str]) -> dict[str, str]:
    if not event_ids:
        return {}
    rows = db.execute(select(EvidenceRow.source_ref, EvidenceRow.hash).where(
        EvidenceRow.tenant_id == tenant_id, EvidenceRow.source_type == "event", EvidenceRow.source_ref.in_(event_ids))).all()
    return {ref: h for ref, h in rows}
