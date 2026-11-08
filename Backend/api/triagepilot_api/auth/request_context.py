"""Per-request context: authenticated identity (tenant from the signed token only), DB session,
permission checks, audit helper and the unit-of-work route class."""

from __future__ import annotations

import asyncio
import inspect
import logging
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from fastapi import Depends, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.authz import (
    Permission,
    ReauthError,
    TokenError,
    decode_reauth_token,
    decode_token,
    permissions_for,
)
from triagepilot_api.auth import sessions
from triagepilot_api.core import otel
from triagepilot_api.core.config import get_settings, jwt_secret
from triagepilot_api.core.errors import ApiError, error_response
from triagepilot_api.db.base import session_factory
from triagepilot_api.db.models import AuthSessionRow, MembershipRow, TenantRow, UserRow
from triagepilot_api.trust import audit


@dataclass
class RequestContext:
    db: Session
    request_id: str
    source_ip: str | None
    user_id: str
    tenant_id: str
    role: str
    email: str = ""
    display_name: str = ""
    is_platform: bool = False
    session_id: str | None = None  # the server-side session behind this access token (None for legacy/dev tokens)
    deferred_audits: list[dict[str, Any]] = field(default_factory=list)
    after_commit: list[Callable[[], None]] = field(default_factory=list)  # run once the request transaction has committed (e.g. publish to the intake queue)

    @property
    def permissions(self) -> frozenset[Permission]:
        perms = permissions_for(self.role)
        return perms | {Permission.PLATFORM_OPERATE} if self.is_platform else perms

    def require(self, permission: Permission, resource: str = "-") -> None:
        if permission not in self.permissions:
            self.deferred_audits.append(
                dict(action="authz.denied", resource=resource, result="denied", details={"permission": permission.value})
            )
            raise ApiError("PERMISSION_DENIED", "You do not have permission to perform this action")

    def audit(self, action: str, resource: str, details: dict[str, Any] | None = None, result: str = "success") -> None:
        audit.record(
            self.db,
            tenant_id=self.tenant_id,
            actor=self.user_id,
            action=action,
            resource=resource,
            correlation_id=self.request_id,
            result=result,
            source_ip=self.source_ip,
            details=details,
        )

    def flush_deferred_audits(self) -> None:
        pending, self.deferred_audits = self.deferred_audits, []
        for item in pending:
            audit.record_independent(
                tenant_id=self.tenant_id,
                actor=self.user_id,
                correlation_id=self.request_id,
                source_ip=self.source_ip,
                **item,
            )


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise ApiError("AUTHENTICATION_REQUIRED", "Authentication required")
    return token.strip()


_WRITING_GETS = ("/export", "/raw", "/download", "/usage/metering")  # GETs that append an audit event (exports, raw evidence access) need a writable session


def _is_read_only(request: Request) -> bool:
    path = request.url.path
    if request.method != "GET" or any(path.endswith(s) for s in _WRITING_GETS) or "/admin/dead-letters/" in path:  # (inspecting a dead letter is audited)
        return False
    return not (path.startswith("/v1/connectors/") and path.endswith("/health"))


def _client_ip(request: Request) -> str:
    from triagepilot_api.core.rate_limit import client_ip  # (ratelimit imports this module)

    return client_ip(request)


def authenticate(request: Request) -> Iterator[RequestContext]:
    """Resolve the caller. Role and membership are re-read from the DB on every request, so a
    demoted or removed user loses access immediately even with an unexpired token."""
    token = _bearer(request)
    try:
        claims = decode_token(token, secret=jwt_secret())
    except TokenError as exc:
        raise ApiError("AUTHENTICATION_REQUIRED", "Invalid or expired token") from exc

    db = session_factory(read_only=_is_read_only(request))()
    db.info["tenant_id"] = claims.tid
    try:
        row = db.execute(
            select(MembershipRow, UserRow, TenantRow)
            .join(UserRow, UserRow.id == MembershipRow.user_id)
            .join(TenantRow, TenantRow.id == MembershipRow.tenant_id)
            .where(MembershipRow.user_id == claims.sub, MembershipRow.tenant_id == claims.tid)
        ).first()
        if row is None or row.UserRow.status != "active" or row.TenantRow.status != "active" or row.MembershipRow.status != "active":
            db.rollback()
            raise ApiError("AUTHENTICATION_REQUIRED", "Invalid or expired token")
        if claims.sid:  # logout / admin revoke / refresh-reuse end a session immediately, not at token expiry
            sess = db.get(AuthSessionRow, claims.sid)
            if sess is None or sess.user_id != claims.sub or sess.revoked_at is not None or sess.expires_at <= sessions.utcnow():
                db.rollback()
                raise ApiError("AUTHENTICATION_REQUIRED", "Invalid or expired token")
        elif get_settings().env == "prod":  # in prod every token is tied to a revocable session
            db.rollback()
            raise ApiError("AUTHENTICATION_REQUIRED", "Invalid or expired token")
        ctx = RequestContext(
            db=db,
            request_id=getattr(request.state, "request_id", "req_unknown"),
            source_ip=_client_ip(request) if request.client else None,  # the real client: X-Forwarded-For is believed only from a TP_TRUSTED_PROXIES peer
            user_id=claims.sub,
            tenant_id=claims.tid,
            role=row.MembershipRow.role,  # authoritative, not the token's claim
            email=row.UserRow.email,
            display_name=row.UserRow.display_name,
            is_platform=bool(row.UserRow.is_platform),
            session_id=claims.sid,
        )
        otel.annotate_request(ctx.tenant_id, ctx.user_id, ctx.role)
        problem = request.scope.get("state", {}).get("input_problem")  # recorded by InputGuardMiddleware: answered only now, to a caller that has proved who they are
        if problem:
            raise ApiError("VALIDATION_ERROR", "Request validation failed", problem)
        request.state.ctx = ctx
        yield ctx
    finally:
        db.close()


def current(ctx: RequestContext = Depends(authenticate)) -> RequestContext:
    return ctx


def check_reauth(ctx: RequestContext, request: Request, *, required: bool, resource: str) -> None:
    """Validate ``X-Reauth-Token`` (password re-entry within 5 minutes, same user and tenant)."""
    token = request.headers.get("x-reauth-token")
    if not token:
        if required:
            ctx.deferred_audits.append(dict(action="authz.reauth_missing", resource=resource, result="denied", details={}))
            raise ApiError("REAUTH_REQUIRED", "Re-authentication required: POST /v1/auth/reauth and send X-Reauth-Token")
        return
    try:
        claims = decode_reauth_token(token, secret=jwt_secret())
    except ReauthError as exc:
        raise ApiError("REAUTH_REQUIRED", "Re-authentication token is invalid or expired") from exc
    if claims.user_id != ctx.user_id or claims.tenant_id != ctx.tenant_id:
        ctx.deferred_audits.append(dict(action="authz.reauth_mismatch", resource=resource, result="denied", details={}))
        raise ApiError("REAUTH_REQUIRED", "Re-authentication token is invalid or expired")


_PERMISSION_CALL = re.compile(r"ctx\.require\(\s*Permission\.([A-Z_0-9]+)")
_ROUTE_PERMISSION: dict[int, Permission | None] = {}


def route_permission(route: APIRoute) -> Permission | None:
    """The ONE permission a handler requires (``ctx.require(Permission.X, ...)``), read from its source and that of the helpers of its own module it calls (one level). None when it requires
    none, or several (a conditional rule): such a route keeps judging the permission where it always did. Used to answer 403 instead of 422 when a caller without the permission sends an
    invalid body (see UnitOfWorkRoute): a role that may not use a route must not learn its request schema from the validation errors."""
    key = id(route.endpoint)
    if key in _ROUTE_PERMISSION:
        return _ROUTE_PERMISSION[key]
    try:
        source = inspect.getsource(route.endpoint)
    except (OSError, TypeError):
        source = ""
    found = set(_PERMISSION_CALL.findall(source))
    module_globals = getattr(route.endpoint, "__globals__", {})
    for name in set(re.findall(r"\b(_\w+)\(", source)):
        helper = module_globals.get(name)
        if inspect.isfunction(helper) and helper.__module__ == route.endpoint.__module__:
            try:
                found |= set(_PERMISSION_CALL.findall(inspect.getsource(helper)))
            except (OSError, TypeError):
                pass
    perm = Permission[next(iter(found))] if len(found) == 1 and next(iter(found)) in Permission.__members__ else None
    _ROUTE_PERMISSION[key] = perm
    return perm


class UnitOfWorkRoute(APIRoute):
    """Commit the request transaction after a successful handler, roll back on any error, then
    persist deferred audit events for denied attempts (so denials survive the rollback)."""

    def get_route_handler(self) -> Callable[[Request], Any]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            try:
                response = await original(request)
            except Exception as exc:
                ctx: RequestContext | None = getattr(request.state, "ctx", None)
                if isinstance(exc, RequestValidationError) and ctx is not None:  # authentication ran first; now the permission, BEFORE the caller is told what is wrong with the body
                    perm = route_permission(self)
                    if perm is not None:
                        try:
                            ctx.require(perm, f"route:{self.path_format}")
                        except ApiError as denied:
                            exc = denied
                if ctx is not None:
                    await run_in_threadpool(ctx.db.rollback)
                    await run_in_threadpool(ctx.flush_deferred_audits)
                if isinstance(exc, ApiError):
                    return error_response(request, exc, exc.headers or None)
                raise
            ctx = getattr(request.state, "ctx", None)
            if ctx is not None:
                try:
                    await run_in_threadpool(ctx.db.commit)
                except Exception:
                    await run_in_threadpool(ctx.db.rollback)
                    raise
                for fn in ctx.after_commit:  # a failure here never fails a request whose data is already committed
                    try:
                        await run_in_threadpool(fn)
                    except Exception:  # noqa: BLE001
                        logging.getLogger("triagepilot.context").warning("after-commit hook failed", exc_info=True)
            response.headers["X-Request-ID"] = getattr(request.state, "request_id", "")
            return response

        return handler


_ = (get_settings, asyncio)
