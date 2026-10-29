"""Threat hunting over normalized events (spec 4.12, FR-018).

Bounds (enforced here, never trusted from the caller): window <= 30 days, <= 500 returned rows, <= 10 s of
scanning, <= 20k candidate rows scanned. The tenant filter is always applied in SQL; ``text`` and all filter
values are bind parameters / exact comparisons and never an authorization filter. Executions are stored with
their resolved query, fingerprint, window and event ids so they can be re-read (never re-run) and exported.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, select
from sqlalchemy.orm import Session
from tp_telemetry import canonical_json, new_id, utcnow
from triagepilot_schemas import (
    HuntExecution,
    HuntFilters,
    HuntGroup,
    HuntQuery,
    HuntResult,
    NormalizedEvent,
)

from .db.models import EvidenceRow, HuntExecutionRow, NormalizedEventRow
from .errors import ApiError
from .search_index import searcher
from .serializers import event_out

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


def execute_query(db: Session, tenant_id: str, q: HuntQuery) -> dict[str, Any]:
    """Run a resolved query. Pure read; returns matched rows (<= limit), totals, groups and scan stats."""
    started = time.monotonic()
    f = q.filters
    stmt = select(NormalizedEventRow).where(
        NormalizedEventRow.tenant_id == tenant_id,  # server-side tenant filter, always
        and_(NormalizedEventRow.event_time >= q.window_from, NormalizedEventRow.event_time <= q.window_to),
    )
    if f.event_type:
        stmt = stmt.where(NormalizedEventRow.event_type == f.event_type)
    if f.source:
        stmt = stmt.where(NormalizedEventRow.source == f.source)
    terms = [t for t in (f.technique, f.host, f.user, f.ip, f.entity, q.text) if t]
    ids = searcher().match_ids(tenant_id, "event", terms, since=q.window_from, until=q.window_to, cap=MAX_SCAN) if terms else None
    if ids is not None:  # the search backend (Elasticsearch) found the candidates; the exact checks below still run on the rows
        stmt = stmt.where(NormalizedEventRow.id.in_(ids))
    else:
        for term in terms:
            stmt = stmt.where(NormalizedEventRow.search_text.like(_like(term), escape="\\"))
    stmt = stmt.order_by(NormalizedEventRow.event_time.desc(), NormalizedEventRow.id)

    matched: list[NormalizedEventRow] = []
    groups: dict[str, dict[str, Any]] = defaultdict(lambda: {"count": 0, "first": None, "last": None})
    scanned, total, timed_out = 0, 0, False
    for row in db.execute(stmt.limit(MAX_SCAN)).scalars():
        scanned += 1
        if _matches(row, f):
            total += 1
            if len(matched) < q.limit:
                matched.append(row)
            if q.group_by != "none":
                for key in _group_key(row, q.group_by):
                    g = groups[key]
                    g["count"] += 1
                    g["first"] = row.event_time if g["first"] is None else min(g["first"], row.event_time)
                    g["last"] = row.event_time if g["last"] is None else max(g["last"], row.event_time)
        if scanned % 500 == 0 and time.monotonic() - started > MAX_SECONDS:
            timed_out = True
            break
    truncated = total > len(matched) or timed_out or scanned >= MAX_SCAN
    ordered = sorted(groups.items(), key=lambda kv: (-kv[1]["count"], kv[0]))[:200]
    return {
        "rows": matched, "total": total, "truncated": truncated, "rows_scanned": scanned,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "groups": [HuntGroup(key=k, count=v["count"], first_seen=v["first"], last_seen=v["last"]) for k, v in ordered],
    }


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
