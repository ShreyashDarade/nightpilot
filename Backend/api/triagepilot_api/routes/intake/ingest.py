from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select

from triagepilot.authz import Permission
from triagepilot.ingestion import MAX_REQUEST_BYTES
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core import metrics
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.rate_limit import limit
from triagepilot_api.db.models import ConnectorRow
from triagepilot_api.intake import async_intake as intake
from triagepilot_api.intake import ingest_signing
from triagepilot_api.intake.ingest_service import ingest_batch
from triagepilot_api.routes.helpers import idem_lookup, idem_store, idempotency_key, ok, request_hash
from triagepilot_schemas import SCHEMA_VERSION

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


async def _raw_body(request: Request) -> bytes:
    return await request.body()  # Starlette caches it: the signature is computed over exactly the bytes that were parsed


@router.post("/ingest/events", response_model=Envelope[IngestResult], dependencies=[Depends(limit("ingest"))])
def ingest_events(body: IngestRequest, request: Request, response: Response, ctx: RequestContext = Depends(current), raw: bytes = Depends(_raw_body)):
    ctx.require(Permission.INGEST_WRITE, "ingest")
    ingest_signing.enforce(ctx, source=body.source, headers=request.headers, raw_body=raw)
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
    # refuse only when the tenant has connectors of this source type and EVERY one of them is paused: one paused connector must not silence its running siblings
    total, running = ctx.db.execute(
        select(func.count(ConnectorRow.id), func.count(ConnectorRow.id).filter(ConnectorRow.paused.is_(False))).where(
            ConnectorRow.tenant_id == ctx.tenant_id, ConnectorRow.type == body.source
        )
    ).one()
    if total and not running:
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
