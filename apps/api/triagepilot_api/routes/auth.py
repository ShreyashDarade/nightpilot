"""Auth: dev JWT login, tenant switching, /me. Tenant scope only ever comes from the signed token."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from datetime import UTC, datetime

from tp_authz import REAUTH_TTL_S, issue_reauth_token, issue_token, verify_password
from triagepilot_schemas import Tenant, User

from .. import audit
from ..config import get_settings, jwt_secret
from ..context import RequestContext, UnitOfWorkRoute, current
from ..db.base import system_session
from ..db.models import MembershipRow, TenantRow, UserRow
from ..envelope import Envelope
from ..errors import ApiError
from ..serializers import tenant_out, user_out
from .common import ok

router = APIRouter(route_class=UnitOfWorkRoute, tags=["auth"])

_DUMMY_HASH = "scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
_attempts: dict[str, deque[float]] = defaultdict(deque)
_lock = threading.Lock()


def _rate_limit(key: str) -> None:
    limit = get_settings().login_rate_limit_per_min
    now = time.monotonic()
    with _lock:
        q = _attempts[key]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= limit:
            raise ApiError("RATE_LIMITED", "Too many login attempts; try again shortly")
        q.append(now)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str
    password: str


class LoginData(BaseModel):
    token: str
    user: User
    tenants: list[Tenant]


class SwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str


class SwitchData(BaseModel):
    token: str
    tenant: Tenant


class MeData(BaseModel):
    user: User
    tenant: Tenant
    permissions: list[str]


@router.post("/auth/login", response_model=Envelope[LoginData])
def login(body: LoginRequest, request: Request) -> dict:
    rid = getattr(request.state, "request_id", "req_unknown")
    ip = request.client.host if request.client else "-"
    email = body.email.strip().lower()
    _rate_limit(f"{ip}|{email}")
    failed_user: tuple[str, str] | None = None
    with system_session() as db:
        user = db.execute(select(UserRow).where(UserRow.email == email)).scalar_one_or_none()
        valid = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)  # constant-ish time
        if not user or not valid or user.status != "active":
            failed_user = (user.id, user.default_tenant_id) if user else None
    if failed_user is not None or user is None:
        if failed_user:
            audit.record_independent(
                tenant_id=failed_user[1], actor=failed_user[0], action="auth.login", resource=f"user:{failed_user[0]}",
                correlation_id=rid, result="failure", source_ip=ip, details={"reason": "bad_credentials"},
            )
        raise ApiError("AUTHENTICATION_REQUIRED", "Invalid email or password")
    with system_session() as db:
        memberships = db.execute(select(MembershipRow).where(MembershipRow.user_id == user.id)).scalars().all()
        roles = {m.tenant_id: m.role for m in memberships}
        tenants = db.execute(select(TenantRow).where(TenantRow.id.in_(list(roles)), TenantRow.status == "active")).scalars().all()
        tenants = sorted(tenants, key=lambda t: t.id)
        default = user.default_tenant_id if user.default_tenant_id in roles else (tenants[0].id if tenants else None)
        if default is None:
            raise ApiError("AUTHENTICATION_REQUIRED", "Invalid email or password")
        out_user = user_out(user, roles[default])
        out_tenants = [tenant_out(t) for t in tenants]
        uid = user.id
    token = issue_token(secret=jwt_secret(), user_id=uid, tenant_id=default, role=roles[default], ttl_s=get_settings().jwt_ttl_s)
    audit.record_independent(
        tenant_id=default, actor=uid, action="auth.login", resource=f"user:{uid}", correlation_id=rid, source_ip=ip, details={}
    )
    return {"data": LoginData(token=token, user=out_user, tenants=out_tenants), "meta": {"request_id": rid}}


@router.post("/auth/switch-tenant", response_model=Envelope[SwitchData])
def switch_tenant(body: SwitchRequest, ctx: RequestContext = Depends(current)) -> dict:
    m = ctx.db.execute(
        select(MembershipRow, TenantRow)
        .join(TenantRow, TenantRow.id == MembershipRow.tenant_id)
        .where(MembershipRow.user_id == ctx.user_id, MembershipRow.tenant_id == body.tenant_id, TenantRow.status == "active")
    ).first()
    if m is None:  # unknown and not-a-member are indistinguishable
        ctx.deferred_audits.append(dict(action="auth.switch_tenant", resource="tenant:-", result="denied", details={}))
        raise ApiError("TENANT_SCOPE_INVALID", "You do not have access to that tenant")
    tenant, role = tenant_out(m.TenantRow), m.MembershipRow.role
    token = issue_token(secret=jwt_secret(), user_id=ctx.user_id, tenant_id=tenant.id, role=role, ttl_s=get_settings().jwt_ttl_s)
    ctx.audit("auth.switch_tenant", f"tenant:{tenant.id}", {"from": ctx.tenant_id, "to": tenant.id})
    return ok(ctx, SwitchData(token=token, tenant=tenant))


class ReauthRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str


class ReauthData(BaseModel):
    reauth_token: str
    expires_at: datetime


@router.post("/auth/reauth", response_model=Envelope[ReauthData])
def reauth(body: ReauthRequest, ctx: RequestContext = Depends(current)) -> dict:
    """Password re-entry -> 5 minute token for sensitive operations (kill switch; approvals when policy requires)."""
    _rate_limit(f"reauth|{ctx.user_id}")
    user = ctx.db.get(UserRow, ctx.user_id)
    ok_pw = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)
    if user is None or not ok_pw:
        ctx.deferred_audits.append(dict(action="auth.reauth", resource=f"user:{ctx.user_id}", result="failure", details={}))
        raise ApiError("AUTHENTICATION_REQUIRED", "Password is incorrect")
    token, exp = issue_reauth_token(secret=jwt_secret(), user_id=ctx.user_id, tenant_id=ctx.tenant_id)
    ctx.audit("auth.reauth", f"user:{ctx.user_id}", {"ttl_s": REAUTH_TTL_S})
    return ok(ctx, ReauthData(reauth_token=token, expires_at=datetime.fromtimestamp(exp, UTC)))


@router.get("/me", response_model=Envelope[MeData])
def me(ctx: RequestContext = Depends(current)) -> dict:
    tenant = ctx.db.get(TenantRow, ctx.tenant_id)
    user = ctx.db.get(UserRow, ctx.user_id)
    assert tenant is not None and user is not None
    return ok(ctx, MeData(user=user_out(user, ctx.role), tenant=tenant_out(tenant),
                          permissions=sorted(p.value for p in ctx.permissions)))
