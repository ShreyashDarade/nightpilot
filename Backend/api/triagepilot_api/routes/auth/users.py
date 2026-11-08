"""User and role administration plus SCIM token management (admin only). Every change is audited; secrets are shown once and never again."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth import sessions
from triagepilot_api.auth import users_admin as ua
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, check_reauth, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import ScimTokenRow
from triagepilot_api.routes.helpers import (
    Cursor,
    decode_cursor,
    idem_lookup,
    idem_store,
    idempotency_key,
    ok,
    paginate,
    request_hash,
)
from triagepilot_schemas import SessionInfo

router = APIRouter(route_class=UnitOfWorkRoute, tags=["admin"])

Role = Literal["analyst_l1", "responder_l2", "soc_manager", "admin", "auditor", "customer_viewer", "ingest_service"]
HumanRole = Literal["analyst_l1", "responder_l2", "soc_manager", "admin", "auditor", "customer_viewer"]  # what an identity provider (SCIM) may grant


class AdminUser(BaseModel):
    id: str
    email: str
    display_name: str
    role: str
    service_account: bool = False  # true for the non-human ingest_service role: the console labels it "Service account"
    status: Literal["active", "disabled"]
    source: Literal["oidc", "scim", "local"]
    last_login_at: datetime | None = None
    created_at: datetime | None = None


class CreateUser(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=320, json_schema_extra={"pattern": r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$"})  # the handler strips and lower-cases first, then applies this format
    display_name: str = Field(default="", max_length=200)
    role: Role
    password: str | None = Field(default=None, min_length=12, max_length=256, repr=False)  # optional break-glass local password (>= 12 characters)

    def __repr_args__(self):  # noqa: ANN204
        return [("email", self.email), ("role", self.role)]


class PatchUser(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role | None = None
    status: Literal["active", "disabled"] | None = None
    display_name: str | None = Field(default=None, min_length=1, max_length=200)


class Revoked(BaseModel):
    revoked: int


class Removed(BaseModel):
    id: str
    removed: bool = True


class CreateScimToken(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="", max_length=100)
    default_role: HumanRole = "analyst_l1"  # role of a SCIM-created user that arrives without a group or role
    allow_admin: StrictBool = False  # may this token put someone into the admin role? (off unless you opt in)


class ScimTokenInfo(BaseModel):
    id: str
    name: str
    last4: str
    default_role: str
    allow_admin: bool
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class ScimTokenCreated(ScimTokenInfo):
    token: str  # shown once


def _who(ctx: RequestContext) -> ua.Subject:
    return ua.Subject(ctx.user_id, ctx.user_id)


def _out(user, m) -> AdminUser:  # noqa: ANN001
    return AdminUser(**ua.view(user, m))


@router.get("/admin/users", response_model=Envelope[list[AdminUser]])
def list_users(ctx: RequestContext = Depends(current), q: str | None = Query(None, max_length=100), role: str | None = None,
               status: str | None = None, limit: int = Query(50, ge=1, le=200), cursor: Cursor = None):
    ctx.require(Permission.USERS_MANAGE, "users")
    off = decode_cursor(cursor)
    rows = ua.listing(ctx.db, ctx.tenant_id, q=q, role=role, status=status, offset=off, limit=limit)
    page, nxt = paginate(rows, off, limit)
    return ok(ctx, [_out(u, m) for u, m in page], nxt)


@router.post("/admin/users", response_model=Envelope[AdminUser], status_code=201)
def create_user(body: CreateUser, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.USERS_MANAGE, "users")
    key = idempotency_key(request)
    assert key is not None
    h = request_hash(body.model_dump(mode="json", exclude={"password"}))
    cached = idem_lookup(ctx, "user.create", key, h)
    if cached is not None:
        return cached
    if body.role == "admin":
        check_reauth(ctx, request, required=True, resource="users")
    user, m = ua.create(ctx.db, ctx.tenant_id, email=body.email, display_name=body.display_name, role=body.role, password=body.password)
    ctx.audit("admin.user.create", f"user:{user.id}", {"email": user.email, "role": m.role, "local_login": body.password is not None})
    out = _out(user, m)
    idem_store(ctx, "user.create", key, h, 201, out.model_dump(mode="json"))
    return ok(ctx, out)


@router.get("/admin/users/{user_id}", response_model=Envelope[AdminUser])
def get_user(user_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.USERS_MANAGE, "users")
    user, m = ua.get(ctx.db, ctx.tenant_id, user_id)
    return ok(ctx, _out(user, m))


@router.patch("/admin/users/{user_id}", response_model=Envelope[AdminUser])
def patch_user(user_id: str, body: PatchUser, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.USERS_MANAGE, f"user:{user_id}")
    if body.role is None and body.status is None and body.display_name is None:
        raise ApiError("VALIDATION_ERROR", "nothing to change: send role, status or display_name")
    user, m = ua.get(ctx.db, ctx.tenant_id, user_id, for_update=True)
    who = _who(ctx)
    if body.role is not None and body.role != m.role and "admin" in (body.role, m.role):
        check_reauth(ctx, request, required=True, resource=f"user:{user_id}")  # making or unmaking an administrator is a re-authentication moment
    old_role = m.role
    try:
        if body.role is not None and ua.set_role(ctx.db, ctx.tenant_id, who, user, m, body.role):
            ctx.audit("admin.user.role_change", f"user:{user.id}", {"from": old_role, "to": m.role})
        if body.status is not None and ua.set_status(ctx.db, ctx.tenant_id, who, user, m, body.status):
            ctx.audit("admin.user.status_change", f"user:{user.id}", {"status": body.status})
    except ApiError as e:
        if e.code == "CONFLICT":  # refused changes leave a trail too (the request rolls back, so write it independently)
            ctx.deferred_audits.append(dict(action="admin.user.change_refused", resource=f"user:{user.id}", result="denied",
                                            details={"reason": (e.details or [{}])[0].get("reason", "conflict")}))
        raise
    if body.display_name is not None and body.display_name != user.display_name:
        user.display_name = body.display_name.strip()
        ctx.audit("admin.user.update", f"user:{user.id}", {"fields": ["display_name"]})
    ctx.db.flush()
    return ok(ctx, _out(user, m))


@router.delete("/admin/users/{user_id}", response_model=Envelope[Removed])
def remove_user(user_id: str, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.USERS_MANAGE, f"user:{user_id}")
    user, m = ua.get(ctx.db, ctx.tenant_id, user_id, for_update=True)
    if m.role == "admin":
        check_reauth(ctx, request, required=True, resource=f"user:{user_id}")
    try:
        ua.remove(ctx.db, ctx.tenant_id, _who(ctx), user, m)
    except ApiError as e:
        if e.code == "CONFLICT":
            ctx.deferred_audits.append(dict(action="admin.user.change_refused", resource=f"user:{user.id}", result="denied",
                                            details={"reason": (e.details or [{}])[0].get("reason", "conflict")}))
        raise
    ctx.audit("admin.user.remove", f"user:{user_id}", {"email": user.email})
    return ok(ctx, Removed(id=user_id))


@router.post("/admin/users/{user_id}/sessions/revoke", response_model=Envelope[Revoked])
def revoke_user_sessions(user_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.USERS_MANAGE, f"user:{user_id}")
    user, _m = ua.get(ctx.db, ctx.tenant_id, user_id)
    n = ua.revoke_sessions(ctx.db, ctx.tenant_id, user)
    ctx.audit("admin.user.sessions_revoke", f"user:{user.id}", {"revoked": n})
    return ok(ctx, Revoked(revoked=n))


@router.get("/admin/users/{user_id}/sessions", response_model=Envelope[list[SessionInfo]])
def list_user_sessions(user_id: str, ctx: RequestContext = Depends(current)):
    """The user's LIVE sessions whose active tenant is the admin's tenant (at most 50, newest first). ``current`` is always false here."""
    ctx.require(Permission.USERS_MANAGE, f"user:{user_id}")
    user, _m = ua.get(ctx.db, ctx.tenant_id, user_id)  # missing and other-tenant users are the same 404
    return ok(ctx, [sessions.info(r) for r in sessions.live_for_user(ctx.db, user.id, tenant_id=ctx.tenant_id)])


# ------------------------------------------------------------------ SCIM tokens


def _token_info(r: ScimTokenRow) -> ScimTokenInfo:
    return ScimTokenInfo(id=r.id, name=r.name, last4=r.last4, default_role=r.default_role, allow_admin=r.allow_admin,
                         created_at=r.created_at, last_used_at=r.last_used_at, revoked_at=r.revoked_at)


@router.get("/admin/scim/tokens", response_model=Envelope[list[ScimTokenInfo]])
def list_scim_tokens(ctx: RequestContext = Depends(current)):
    ctx.require(Permission.USERS_MANAGE, "scim_tokens")
    rows = ctx.db.execute(select(ScimTokenRow).where(ScimTokenRow.tenant_id == ctx.tenant_id).order_by(ScimTokenRow.created_at.desc())).scalars().all()
    return ok(ctx, [_token_info(r) for r in rows])


@router.post("/admin/scim/tokens", response_model=Envelope[ScimTokenCreated], status_code=201)
def create_scim_token(body: CreateScimToken, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.USERS_MANAGE, "scim_tokens")
    check_reauth(ctx, request, required=True, resource="scim_tokens")
    if "." in ctx.tenant_id:
        raise ApiError("VALIDATION_ERROR", "this tenant id cannot be used in a SCIM token")
    tid = new_id("scm")
    secret = secrets.token_urlsafe(32)
    token = f"tpscim.{ctx.tenant_id}.{tid}.{secret}"
    row = ScimTokenRow(id=tid, tenant_id=ctx.tenant_id, name=body.name.strip(), token_hash=hashlib.sha256(secret.encode()).hexdigest(),
                       last4=secret[-4:], default_role=body.default_role, allow_admin=body.allow_admin, created_by=ctx.user_id, created_at=utcnow())
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("admin.scim_token.create", f"scim_token:{tid}", {"last4": row.last4, "default_role": row.default_role, "allow_admin": row.allow_admin})
    return ok(ctx, ScimTokenCreated(**_token_info(row).model_dump(), token=token))


@router.post("/admin/scim/tokens/{token_id}/revoke", response_model=Envelope[ScimTokenInfo])
def revoke_scim_token(token_id: str, request: Request, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.USERS_MANAGE, f"scim_token:{token_id}")
    check_reauth(ctx, request, required=True, resource=f"scim_token:{token_id}")
    row = ctx.db.execute(select(ScimTokenRow).where(ScimTokenRow.tenant_id == ctx.tenant_id, ScimTokenRow.id == token_id).with_for_update()).scalar_one_or_none()
    if row is None:
        raise not_found("scim token")
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        ctx.audit("admin.scim_token.revoke", f"scim_token:{token_id}", {"last4": row.last4})
    return ok(ctx, _token_info(row))
