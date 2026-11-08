"""Dead letters (FR-003): events that could not be turned into alerts (parse/mapping failures, an intake worker that gave up) are listed, inspected and replayed here.

Admin only; every inspection and replay is audited. A replay puts the preserved raw payload back through the CURRENT parser/pipeline (so a fixed normalizer rescues what an old
one rejected): synchronously in sync mode, by re-queueing in async mode. The raw payload and its hash never change; only its processing state does."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.ingestion import BlobIntegrityError, IntakeMessage
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.core.runtime_services import blobs, enrichment
from triagepilot_api.db.models import DeadLetterRow, RawEventRow
from triagepilot_api.intake import async_intake as intake
from triagepilot_api.intake.pipeline import IdFactory, process_raw
from triagepilot_api.routes.helpers import Cursor, decode_cursor, ok, paginate

router = APIRouter(route_class=UnitOfWorkRoute, tags=["ingest"])

MAX_PAYLOAD_BYTES = 64 * 1024
MAX_BULK = 500


class DeadLetterOut(BaseModel):
    id: str
    source: str
    raw_event_id: str | None
    reason_code: str
    detail: str
    created_at: datetime
    replayed_at: datetime | None
    replayable: bool  # the raw payload is still held (a connector's counts-only records and expired payloads cannot be replayed)
    raw_status: str | None = None


class DeadLetterDetail(DeadLetterOut):
    raw: dict[str, Any] | None = None  # hash, size, received_at, parser_version, parse_issues, retention class
    payload: Any = None  # the stored event (JSON), capped at 64 KB
    payload_truncated: bool = False


class ReplayResult(BaseModel):
    replayed: int
    queued: bool  # true = re-queued for the intake consumers (async mode); false = processed during this request
    outcome: dict[str, int] = Field(default_factory=dict)  # sync mode: accepted / duplicate / rejected


class BulkReplay(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[Annotated[str, StringConstraints(min_length=1, max_length=64)]] | None = Field(default=None, max_length=MAX_BULK)  # ids are at most 64 characters: MAX_BULK of them stay far below the body cap
    reason_code: str | None = Field(default=None, max_length=64)
    source: str | None = Field(default=None, max_length=32)
    limit: int = Field(default=100, ge=1, le=MAX_BULK)


def _out(d: DeadLetterRow, raw: RawEventRow | None) -> DeadLetterOut:
    replayable = bool(d.raw_event_id and raw is not None and raw.payload_ref.startswith("blob://") and raw.retention_class != "expired")
    return DeadLetterOut(id=d.id, source=d.source, raw_event_id=d.raw_event_id, reason_code=d.reason_code, detail=d.detail, created_at=d.created_at,
                         replayed_at=d.replayed_at, replayable=replayable, raw_status=raw.mapping_status if raw else None)


def _raws(ctx: RequestContext, rows: list[DeadLetterRow]) -> dict[str, RawEventRow]:
    ids = [r.raw_event_id for r in rows if r.raw_event_id]
    if not ids:
        return {}
    return {r.id: r for r in ctx.db.execute(select(RawEventRow).where(RawEventRow.tenant_id == ctx.tenant_id, RawEventRow.id.in_(ids))).scalars()}


@router.get("/admin/dead-letters", response_model=Envelope[list[DeadLetterOut]])
def list_dead_letters(ctx: RequestContext = Depends(current), status: str | None = Query(None, pattern="^(open|replayed)$"), reason_code: str | None = Query(None, max_length=64),
                      source: str | None = Query(None, max_length=32), limit: int = Query(50, ge=1, le=200), cursor: Cursor = None):
    ctx.require(Permission.ADMIN_SETTINGS, "dead_letters")
    off = decode_cursor(cursor)
    stmt = select(DeadLetterRow).where(DeadLetterRow.tenant_id == ctx.tenant_id)
    if status == "open":
        stmt = stmt.where(DeadLetterRow.replayed_at.is_(None))
    elif status == "replayed":
        stmt = stmt.where(DeadLetterRow.replayed_at.is_not(None))
    if reason_code:
        stmt = stmt.where(DeadLetterRow.reason_code == reason_code)
    if source:
        stmt = stmt.where(DeadLetterRow.source == source)
    rows = list(ctx.db.execute(stmt.order_by(DeadLetterRow.created_at.desc(), DeadLetterRow.id).offset(off).limit(limit + 1)).scalars())
    page, nxt = paginate(rows, off, limit)
    raws = _raws(ctx, page)
    return ok(ctx, [_out(d, raws.get(d.raw_event_id or "")) for d in page], nxt)


def _get(ctx: RequestContext, dead_letter_id: str, *, for_update: bool = False) -> DeadLetterRow:
    stmt = select(DeadLetterRow).where(DeadLetterRow.tenant_id == ctx.tenant_id, DeadLetterRow.id == dead_letter_id)
    d = ctx.db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()
    if d is None:
        raise not_found("dead letter")
    return d


@router.get("/admin/dead-letters/{dead_letter_id}", response_model=Envelope[DeadLetterDetail])
def get_dead_letter(dead_letter_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, f"dead_letter:{dead_letter_id}")
    d = _get(ctx, dead_letter_id)
    raw = ctx.db.execute(select(RawEventRow).where(RawEventRow.tenant_id == ctx.tenant_id, RawEventRow.id == d.raw_event_id)).scalar_one_or_none() if d.raw_event_id else None
    out = DeadLetterDetail(**_out(d, raw).model_dump())
    if raw is not None:
        out.raw = {"payload_hash": raw.payload_hash, "size_bytes": raw.size_bytes, "received_at": raw.received_at.isoformat().replace("+00:00", "Z"), "parser_version": raw.parser_version,
                   "mapping_status": raw.mapping_status, "parse_issues": raw.parse_issues, "retention_class": raw.retention_class, "ingest_key": raw.ingest_key}
        if out.replayable:
            try:
                data = blobs().get(raw.payload_ref)
                out.payload_truncated = len(data) > MAX_PAYLOAD_BYTES
                text = data[:MAX_PAYLOAD_BYTES].decode("utf-8", "replace")
                try:
                    out.payload = json.loads(text) if not out.payload_truncated else text
                except ValueError:
                    out.payload = text
            except (KeyError, BlobIntegrityError):
                out.replayable = False
    ctx.audit("dead_letter.inspect", f"dead_letter:{d.id}", {"reason_code": d.reason_code, "payload_included": out.payload is not None})
    return ok(ctx, out)


def _replay(ctx: RequestContext, rows: list[DeadLetterRow]) -> ReplayResult:
    raws = _raws(ctx, rows)
    now = utcnow()
    todo: list[tuple[DeadLetterRow, RawEventRow]] = []
    for d in rows:
        raw = raws.get(d.raw_event_id or "")
        if d.replayed_at is None and raw is not None and _out(d, raw).replayable:
            todo.append((d, raw))
    if not todo:
        return ReplayResult(replayed=0, queued=intake.resolve_mode() == "async")
    outcome: dict[str, int] = {"accepted": 0, "duplicate": 0, "rejected": 0}
    if intake.resolve_mode() == "async":
        messages = []
        for d, raw in todo:
            raw.mapping_status = intake.QUEUED
            d.replayed_at = now
            messages.append(IntakeMessage(id=new_id("msg"), tenant_id=ctx.tenant_id, source=raw.source, raw_event_id=raw.id, correlation_id=ctx.request_id, extra={"actor": ctx.user_id}))
        ctx.db.flush()
        ctx.after_commit.append(lambda: intake.publish(messages))
        queued = True
    else:
        ids, store, enrich = IdFactory(), blobs(), enrichment()
        for d, raw in todo:
            raw.mapping_status = "pending"
            d.replayed_at = now
            ctx.db.flush()
            out = process_raw(ctx.db, store, enrich, ids, raw, actor=ctx.user_id, correlation_id=ctx.request_id)
            outcome[out.status if out.status in outcome else "rejected"] += 1
        queued = False
    ctx.audit("dead_letter.replay", f"dead_letters:{len(todo)}", {"count": len(todo), "queued": queued, "ids": [d.id for d, _ in todo][:50], "outcome": outcome})
    return ReplayResult(replayed=len(todo), queued=queued, outcome=outcome if not queued else {})


@router.post("/admin/dead-letters/{dead_letter_id}/replay", response_model=Envelope[ReplayResult])
def replay_one(dead_letter_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, f"dead_letter:{dead_letter_id}")
    d = _get(ctx, dead_letter_id, for_update=True)
    if d.replayed_at is not None:
        raise ApiError("CONFLICT", "this dead letter was already replayed")
    res = _replay(ctx, [d])
    if res.replayed == 0:
        raise ApiError("CONFLICT", "this dead letter cannot be replayed: its raw payload is not available (counts-only record, or expired by retention)")
    return ok(ctx, res)


@router.post("/admin/dead-letters/replay", response_model=Envelope[ReplayResult])
def replay_many(body: BulkReplay, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.ADMIN_SETTINGS, "dead_letters")
    stmt = select(DeadLetterRow).where(DeadLetterRow.tenant_id == ctx.tenant_id, DeadLetterRow.replayed_at.is_(None))
    if body.ids is not None:
        stmt = stmt.where(DeadLetterRow.id.in_(body.ids))
    if body.reason_code:
        stmt = stmt.where(DeadLetterRow.reason_code == body.reason_code)
    if body.source:
        stmt = stmt.where(DeadLetterRow.source == body.source)
    rows = list(ctx.db.execute(stmt.order_by(DeadLetterRow.created_at).limit(body.limit).with_for_update()).scalars())
    return ok(ctx, _replay(ctx, rows))
