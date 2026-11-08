"""Shared route helpers: pagination cursors, idempotency, tenant-scoped lookups."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, TypeVar

from fastapi import Query, Request
from fastapi.responses import JSONResponse
from pydantic import BeforeValidator
from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import canonical_json, utcnow
from triagepilot_api.auth.request_context import RequestContext
from triagepilot_api.core.envelope import wrap
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import IdempotencyRow, MembershipRow

T = TypeVar("T")
MAX_LIMIT = 200


CURSOR_PATTERN = r"^c1\.[0-9]{1,9}$"
# Declared in the OpenAPI document as an opaque token of one fixed shape: whatever matches the pattern is a valid cursor (never rejected), anything else is a schema violation (422).
Cursor = Annotated[str | None, Query(pattern=CURSOR_PATTERN, max_length=16, description="Opaque pagination cursor: pass back the `next_cursor` of the previous page unchanged.")]


def decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    if re.fullmatch(CURSOR_PATTERN, cursor) is None:  # the routes declare the pattern; this guards callers that reach the helper without it
        raise ApiError("VALIDATION_ERROR", "invalid cursor")
    return int(cursor[3:])


def encode_cursor(offset: int) -> str:
    return f"c1.{offset}"


_ISO_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?([Zz]|[+-]\d{2}:?\d{2})?$")


def _iso_only(value: Any) -> Any:  # noqa: ANN401
    """Pydantic turns ``0.5`` or ``1700000000`` into a date (Unix time); the OpenAPI document says ``format: date-time``, so only an ISO 8601 date-time is accepted."""
    if isinstance(value, str) and _ISO_DATETIME.fullmatch(value) is None:
        raise ValueError("must be an ISO 8601 date-time (for example 2026-11-07T10:00:00Z)")
    return value


QueryTime = Annotated[datetime | None, BeforeValidator(_iso_only)]
QueryFrom = Annotated[datetime | None, BeforeValidator(_iso_only), Query(alias="from")]


def bounded_window(start: datetime | None, end: datetime | None, *, default_days: int, max_days: int) -> tuple[datetime, datetime, list[str]]:
    """A read window that is always answerable. Schema-valid values never produce a 4xx: a window longer than ``max_days`` is cut to its newest ``max_days`` and a ``from`` that
    is not before ``to`` is cut to the last second before ``to``; each cut is reported in ``meta.warnings`` so the caller sees what was answered."""
    def aware(d: datetime) -> datetime:
        return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)

    wt = aware(end) if end is not None else utcnow()
    wf = aware(start) if start is not None else wt - timedelta(days=default_days)
    warnings: list[str] = []
    if wf >= wt:
        wf = wt - timedelta(seconds=1)
        warnings.append("from was not before to: the window was reduced to the last second before to")
    if wt - wf > timedelta(days=max_days):
        wf = wt - timedelta(days=max_days)
        warnings.append(f"the window exceeds {max_days} days: it was cut to the newest {max_days} days")
    return wf, wt, warnings


def paginate(rows: list[T], offset: int, limit: int) -> tuple[list[T], str | None]:
    """``rows`` must have been fetched with ``limit + 1``."""
    if len(rows) > limit:
        return rows[:limit], encode_cursor(offset + limit)
    return rows, None


def ok(ctx: RequestContext, data: Any, next_cursor: str | None = None, *, warnings: list[str] | None = None,
       recommended: dict[str, Any] | None = None) -> dict[str, Any]:
    return wrap(data, ctx.request_id, next_cursor, warnings=warnings, recommended=recommended)


def get_or_404(db: Session, model: Any, ctx: RequestContext, ident: str, what: str, *, for_update: bool = False) -> Any:
    """Tenant-scoped primary-key lookup; missing and other-tenant rows are indistinguishable."""
    stmt = select(model).where(model.id == ident, model.tenant_id == ctx.tenant_id)
    if for_update:
        stmt = stmt.with_for_update()
    row = db.execute(stmt).scalar_one_or_none()
    if row is None:
        raise not_found(what)
    return row


def require_member(db: Session, ctx: RequestContext, user_id: str | None) -> None:
    if user_id is None:
        return
    exists = db.execute(
        select(MembershipRow.id).where(MembershipRow.user_id == user_id, MembershipRow.tenant_id == ctx.tenant_id, MembershipRow.status == "active")
    ).first()
    if not exists:
        raise not_found("user")


# ---------------------------------------------------------------- idempotency (spec 11)


def idempotency_key(request: Request, required: bool = True) -> str | None:
    key = request.headers.get("idempotency-key")
    if key is None or not key.strip():
        if required:
            raise ApiError("VALIDATION_ERROR", "Idempotency-Key header is required for this operation")
        return None
    key = key.strip()
    if len(key) > 128 or not key.isprintable():
        raise ApiError("VALIDATION_ERROR", "Idempotency-Key is invalid")
    return key


def request_hash(body: Any) -> str:
    return hashlib.sha256(canonical_json(body).encode()).hexdigest()


def idem_lookup(ctx: RequestContext, scope: str, key: str, body_hash: str) -> JSONResponse | None:
    row = ctx.db.execute(
        select(IdempotencyRow).where(
            IdempotencyRow.tenant_id == ctx.tenant_id, IdempotencyRow.scope == scope, IdempotencyRow.key == key
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    if row.request_hash != body_hash:
        raise ApiError("CONFLICT", "Idempotency-Key was already used with a different request")
    return JSONResponse(
        status_code=row.status_code,
        content=wrap(row.response, ctx.request_id),
        headers={"Idempotent-Replay": "true", "X-Request-ID": ctx.request_id},
    )


def idem_store(ctx: RequestContext, scope: str, key: str, body_hash: str, status_code: int, data: Any) -> None:
    ctx.db.add(IdempotencyRow(
        tenant_id=ctx.tenant_id, scope=scope, key=key, request_hash=body_hash, status_code=status_code,
        response=json.loads(canonical_json(data)), created_at=utcnow(),
    ))
    ctx.db.flush()
