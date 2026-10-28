from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from tp_authz import Permission
from tp_ingestion import MAX_REQUEST_BYTES

from .. import metrics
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


class Rejected(BaseModel):
    index: int
    code: str
    message: str


class IngestResult(BaseModel):
    accepted: int
    duplicates: int
    rejected: list[Rejected]


@router.post("/ingest/events", response_model=Envelope[IngestResult], dependencies=[Depends(limit("ingest"))])
def ingest_events(body: IngestRequest, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.INGEST_WRITE, "ingest")
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_REQUEST_BYTES:
        raise ApiError("PAYLOAD_TOO_LARGE", "request body too large")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump())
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
    result = ingest_batch(
        ctx.db, tenant_id=ctx.tenant_id, actor=ctx.user_id, source=body.source, events=body.events, ingest_key=key,
        correlation_id=ctx.request_id, source_ip=ctx.source_ip,
    )
    idem_store(ctx, "ingest", key, h, 200, result)
    metrics.INGEST_EVENTS.labels(body.source, "accepted").inc(int(result.get("accepted", 0)))
    metrics.INGEST_EVENTS.labels(body.source, "duplicate").inc(int(result.get("duplicates", 0)))
    metrics.INGEST_EVENTS.labels(body.source, "rejected").inc(len(result.get("rejected", [])))
    return ok(ctx, result)


_ = JSONResponse
