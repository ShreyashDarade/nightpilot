"""Shared route helpers: pagination cursors, idempotency, tenant-scoped lookups."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, TypeVar

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session
from tp_telemetry import canonical_json, utcnow

from triagepilot_api.auth.request_context import RequestContext
from triagepilot_api.core.envelope import wrap
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import IdempotencyRow, MembershipRow

T = TypeVar("T")
MAX_LIMIT = 200


def decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        data = json.loads(base64.urlsafe_b64decode(cursor.encode() + b"=" * (-len(cursor) % 4)))
        off = int(data["o"])
    except Exception as exc:  # noqa: BLE001
        raise ApiError("VALIDATION_ERROR", "invalid cursor") from exc
    if off < 0:
        raise ApiError("VALIDATION_ERROR", "invalid cursor")
    return off


def encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(json.dumps({"o": offset}).encode()).decode().rstrip("=")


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
