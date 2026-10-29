from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from tp_authz import Permission
from tp_ingestion import MAX_REQUEST_BYTES
from triagepilot_schemas import SCHEMA_VERSION

from .. import intake, metrics
from ..context import RequestContext, UnitOfWorkRoute, current
from ..db.models import ConnectorRow
from ..envelope import Envelope
from ..errors import ApiError
from ..ingest_service import ingest_batch
from ..ratelimit import limit
from .common import idem_lookup, idem_store, idempotency_key, ok, request_hash

router = APIRouter(route_class=UnitOfWorkRoute, tags=["ingest"])


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str
    events: list[Any]
    schema_version: str | None = None  # optional: the envelope/schema version the sender wrote against; an unsupported MAJOR is refused (422), not guessed at


class Rejected(BaseModel):
    index: int
    code: str
    message: str


class IngestResult(BaseModel):
    accepted: int
    duplicates: int
    rejected: list[Rejected]
    schema_version: str = SCHEMA_VERSION  # the version this server normalizes to; every stored event carries it (and its parser_version)
    queued: bool = False  # true in async mode: "accepted" means stored and queued (HTTP 202); normalization, scoring and correlation follow within seconds


@router.post("/ingest/events", response_model=Envelope[IngestResult], dependencies=[Depends(limit("ingest"))])
def ingest_events(body: IngestRequest, request: Request, response: Response, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INGEST_WRITE, "ingest")
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_REQUEST_BYTES:
        raise ApiError("PAYLOAD_TOO_LARGE", "request body too large")
    if body.schema_version is not None and body.schema_version.split(".")[0] != SCHEMA_VERSION.split(".")[0]:
        raise ApiError("VALIDATION_ERROR", f"unsupported schema_version '{body.schema_version[:20]}'", [{"supported_major": SCHEMA_VERSION.split(".")[0], "current": SCHEMA_VERSION}])
    key = idempotency_key(request)
    assert key is not None
    is_async = intake.resolve_mode() == "async"
    prepared_events = intake.prepare_events(body.events) if is_async else None
    h = request_hash({"source": body.source, "events": prepared_events[2]}) if prepared_events is not None else request_hash(body.model_dump())
    cached = idem_lookup(ctx, "ingest", key, h)
    if cached is not None:
        return cached
    paused = ctx.db.execute(
        select(ConnectorRow.id).where(
            ConnectorRow.tenant_id == ctx.tenant_id, ConnectorRow.type == body.source, ConnectorRow.paused.is_(True)
        ).limit(1)
    ).first()
    if paused:
        raise ApiError("CONNECTOR_UNAVAILABLE", "the connector for this source is paused")
    if is_async:
        intake.check_capacity()
        result, messages = intake.accept_batch(
            ctx.db, tenant_id=ctx.tenant_id, actor=ctx.user_id, source=body.source, events=body.events, ingest_key=key,
            correlation_id=ctx.request_id, source_ip=ctx.source_ip, prepared_events=prepared_events,
        )
        ctx.after_commit.append(lambda: intake.publish(messages))  # only once the rows are durable; a failed publish is repaired by the sweeper
        response.status_code = 202
        result["schema_version"] = SCHEMA_VERSION  # in the stored answer too, so a replay is byte-for-byte the same
        idem_store(ctx, "ingest", key, h, 202, result)
        metrics.INGEST_EVENTS.labels(body.source, "accepted").inc(int(result.get("accepted", 0)))
        metrics.INGEST_EVENTS.labels(body.source, "duplicate").inc(int(result.get("duplicates", 0)))
        metrics.INGEST_EVENTS.labels(body.source, "rejected").inc(len(result.get("rejected", [])))
        return ok(ctx, result)
    result = ingest_batch(
        ctx.db, tenant_id=ctx.tenant_id, actor=ctx.user_id, source=body.source, events=body.events, ingest_key=key,
        correlation_id=ctx.request_id, source_ip=ctx.source_ip,
    )
    result["schema_version"] = SCHEMA_VERSION
    result.setdefault("queued", False)  # the stored answer equals the first answer field for field
    idem_store(ctx, "ingest", key, h, 200, result)
    metrics.INGEST_EVENTS.labels(body.source, "accepted").inc(int(result.get("accepted", 0)))
    metrics.INGEST_EVENTS.labels(body.source, "duplicate").inc(int(result.get("duplicates", 0)))
    metrics.INGEST_EVENTS.labels(body.source, "rejected").inc(len(result.get("rejected", [])))
    return ok(ctx, result)


_ = JSONResponse
