"""Auth: dev JWT login, tenant switching, /me. Tenant scope only ever comes from the signed token."""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from triagepilot.authz import (
    REAUTH_TTL_S,
    TokenError,
    decode_token,
    issue_reauth_token,
    issue_token,
    verify_password,
)
from triagepilot.telemetry import utcnow
from triagepilot_api.auth import identity, oidc, sessions
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core import metrics
from triagepilot_api.core.config import get_settings, jwt_secret
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.rate_limit import limit_ip
from triagepilot_api.core.serializers import tenant_out, user_out
from triagepilot_api.db.base import system_session
from triagepilot_api.db.models import AuthSessionRow, MembershipRow, TenantRow, UserRow
from triagepilot_api.routes.helpers import ok
from triagepilot_api.trust import audit
from triagepilot_schemas import Tenant, User

router = APIRouter(route_class=UnitOfWorkRoute, tags=["auth"])
log = logging.getLogger("triagepilot.auth")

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


class PortalInfo(BaseModel):
    comments_enabled: bool


class MeData(BaseModel):
    user: User
    tenant: Tenant
    permissions: list[str]
    portal: PortalInfo | None = None  # only for the customer_viewer role: lets the portal hide the comment box up front instead of learning from a 403


def _origin_ok(request: Request) -> bool:
    """CSRF guard for the cookie-authenticated endpoints (refresh/logout): a browser POST carries Origin; it must be ours."""
    cfg = get_settings()
    origin = request.headers.get("origin")
    allowed = {o.rstrip("/") for o in cfg.cors_origins} | ({cfg.public_url.rstrip("/")} if cfg.public_url else set())
    if origin is None:
        return cfg.env != "prod"  # curl/tests have no Origin; a real browser always sends one on a cross-site POST
    return origin.rstrip("/") in allowed


def _set_refresh_cookie(response: Response, session_id: str, token: str) -> None:
    attrs = sessions.cookie_attrs()
    response.set_cookie(value=sessions.cookie_value(session_id, token), **attrs)  # type: ignore[arg-type]


def _clear_refresh_cookie(response: Response) -> None:
    attrs = sessions.cookie_attrs()
    response.delete_cookie(key=sessions.COOKIE_NAME, path=str(attrs["path"]), httponly=True, secure=bool(attrs["secure"]), samesite="strict")


def _login_data(db, user: UserRow, *, session_id: str, preferred_tenant: str | None = None) -> tuple[LoginData, str, str]:  # noqa: ANN001
    """Memberships -> active tenant -> access token tied to the session. Returns (payload, tenant, role)."""
    memberships = db.execute(select(MembershipRow).where(MembershipRow.user_id == user.id, MembershipRow.status == "active")).scalars().all()
    roles = {m.tenant_id: m.role for m in memberships}
    tenants = sorted(db.execute(select(TenantRow).where(TenantRow.id.in_(list(roles)), TenantRow.status == "active")).scalars(), key=lambda t: t.id)
    pick = preferred_tenant if preferred_tenant in roles else user.default_tenant_id
    default = pick if pick in roles else (tenants[0].id if tenants else None)
    if default is None:
        raise ApiError("AUTHENTICATION_REQUIRED", "Invalid email or password")
    token = issue_token(secret=jwt_secret(), user_id=user.id, tenant_id=default, role=roles[default], ttl_s=get_settings().jwt_ttl_s, session_id=session_id)
    return LoginData(token=token, user=user_out(user, roles[default]), tenants=[tenant_out(t) for t in tenants]), default, roles[default]


@router.post("/auth/login", response_model=Envelope[LoginData], dependencies=[Depends(limit_ip("auth"))])
def login(body: LoginRequest, request: Request, response: Response) -> dict:
    rid = getattr(request.state, "request_id", "req_unknown")
    ip = request.client.host if request.client else "-"
    email = body.email.strip().lower()
    cfg = get_settings()
    break_glass = cfg.env == "prod"
    if break_glass and not cfg.local_login:  # prod: OIDC only; password login exists only as an explicit, audited break-glass path
        raise ApiError("LOCAL_LOGIN_DISABLED", "Password login is disabled; sign in through your identity provider")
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
        metrics.AUTH_EVENTS.labels("local", "failure").inc()
        raise ApiError("AUTHENTICATION_REQUIRED", "Invalid email or password")
    with system_session() as db:
        u = db.get(UserRow, user.id)
        assert u is not None
        row, refresh_token = sessions.create(db, user_id=u.id, tenant_id=u.default_tenant_id, method="local", auth_time=None, ip=ip,
                                             user_agent=request.headers.get("user-agent"))
        data, default, _role = _login_data(db, u, session_id=row.id)
        row.tenant_id = default
        u.last_login_at = utcnow()
        sid, uid = row.id, u.id
    _set_refresh_cookie(response, sid, refresh_token)
    metrics.AUTH_EVENTS.labels("local", "success").inc()
    audit.record_independent(
        tenant_id=default, actor=uid, action="auth.login", resource=f"user:{uid}", correlation_id=rid, source_ip=ip,
        details={"method": "local_break_glass"} if break_glass else {},
    )
    if break_glass:  # a second, searchable record: every break-glass sign-in is an event worth reviewing
        audit.record_independent(tenant_id=default, actor=uid, action="auth.break_glass_login", resource=f"user:{uid}", correlation_id=rid,
                                 source_ip=ip, details={"note": "local password login used in prod"})
    return {"data": data, "meta": {"request_id": rid}}


# ---------------------------------------------------------------- OIDC (authorization code + PKCE) and sessions


class OidcConfig(BaseModel):
    enabled: bool
    issuer: str | None = None
    client_id: str | None = None
    scopes: str | None = None
    redirect_uri: str | None = None
    local_login_enabled: bool
    authorization_endpoint: str | None = None  # from the IdP's discovery document (best effort)
    end_session_endpoint: str | None = None


@router.get("/auth/oidc/config", response_model=Envelope[OidcConfig])
def oidc_config(request: Request) -> dict:
    cfg = get_settings()
    rid = getattr(request.state, "request_id", "req_unknown")
    local = cfg.env != "prod" or cfg.local_login
    if not oidc.enabled(cfg):
        return {"data": OidcConfig(enabled=False, local_login_enabled=local), "meta": {"request_id": rid}}
    auth_ep = end_ep = None
    try:
        meta = oidc.metadata(cfg)
        auth_ep, end_ep = meta.get("authorization_endpoint"), meta.get("end_session_endpoint")
    except ApiError:
        log.warning("oidc discovery unavailable while serving /auth/oidc/config")
    return {"data": OidcConfig(enabled=True, issuer=cfg.oidc_issuer, client_id=cfg.oidc_client_id, scopes=cfg.oidc_scopes,
                               redirect_uri=cfg.oidc_redirect_uri, local_login_enabled=local, authorization_endpoint=auth_ep,
                               end_session_endpoint=end_ep), "meta": {"request_id": rid}}


class OidcCallback(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=1, max_length=4096)
    code_verifier: str = Field(min_length=43, max_length=128)
    redirect_uri: str = Field(min_length=1, max_length=2000)
    nonce: str | None = Field(default=None, max_length=256)


def _verified_claims(body: OidcCallback, *, max_auth_age_s: int | None = None) -> dict:
    if not oidc.enabled():
        raise ApiError("NOT_FOUND", "OIDC sign-in is not configured")
    raw = oidc.exchange_code(body.code, body.code_verifier, body.redirect_uri)
    return oidc.verify_id_token(raw, nonce=body.nonce, max_auth_age_s=max_auth_age_s)


@router.post("/auth/oidc/callback", response_model=Envelope[LoginData], dependencies=[Depends(limit_ip("auth"))])
def oidc_callback(body: OidcCallback, request: Request, response: Response) -> dict:
    rid = getattr(request.state, "request_id", "req_unknown")
    ip = request.client.host if request.client else "-"
    _rate_limit(f"oidc|{ip}")
    cfg = get_settings()
    try:
        claims = _verified_claims(body)
        access = oidc.resolve_access(claims, cfg)
    except oidc.OidcError as e:
        log.warning("oidc sign-in refused: %s", e.reason)
        raise
    deny: str | None = None
    sid = uid = tenant = refresh_token = ""
    data = None
    with system_session() as db:
        user = None
        try:
            user = identity.provision_oidc_user(db, claims, access, (cfg.oidc_issuer or "").rstrip("/"), cfg)
        except oidc.OidcError as e:
            deny = e.reason
        if user is not None and not identity.memberships_of(db, user.id, active_only=True):
            deny = "no_mapped_groups"
            sessions.revoke_user(db, user.id, "access_removed")  # groups were removed at the IdP: end their sessions now
        if deny is None and user is not None:
            auth_time = oidc.to_datetime(claims.get("auth_time"))
            row, refresh_token = sessions.create(db, user_id=user.id, tenant_id=user.default_tenant_id, method="oidc", auth_time=auth_time, ip=ip,
                                                 user_agent=request.headers.get("user-agent"))
            data, tenant, _role = _login_data(db, user, session_id=row.id)
            row.tenant_id = tenant
            sid, uid = row.id, user.id
    if deny is not None:
        log.warning("oidc sign-in refused: %s", deny)
        metrics.AUTH_EVENTS.labels("oidc", "failure").inc()
        raise oidc.OidcError(deny)
    metrics.AUTH_EVENTS.labels("oidc", "success").inc()
    _set_refresh_cookie(response, sid, refresh_token)
    audit.record_independent(tenant_id=tenant, actor=uid, action="auth.oidc_login", resource=f"user:{uid}", correlation_id=rid, source_ip=ip,
                             details={"method": "oidc", "groups_mapped": len(access.tenants)})
    return {"data": data, "meta": {"request_id": rid}}


def _tenant_of_user(user_id: str) -> str | None:
    with system_session() as db:
        u = db.get(UserRow, user_id)
        return u.default_tenant_id if u else None


@router.post("/auth/refresh", response_model=Envelope[LoginData], dependencies=[Depends(limit_ip("auth"))])
def refresh(request: Request, response: Response) -> dict:
    """Rotate the refresh cookie and issue a new 15 minute access token. Replaying an already-rotated cookie revokes the session."""
    rid = getattr(request.state, "request_id", "req_unknown")
    ip = request.client.host if request.client else "-"
    if not _origin_ok(request):
        raise ApiError("AUTHENTICATION_REQUIRED", "Invalid or expired session")
    _rate_limit(f"refresh|{ip}")
    cookie = request.cookies.get(sessions.COOKIE_NAME)
    reuse_of: tuple[str, str] | None = None
    ok_row = None
    new: str | None = None
    sid = uid = ""
    data = None
    with system_session() as db:
        try:
            ok_row, new = sessions.rotate(db, cookie)
        except sessions.SessionError as e:
            if e.reason == "refresh_reuse":
                parsed = sessions.parse_cookie(cookie)
                if parsed:
                    sess = db.get(AuthSessionRow, parsed[0])
                    reuse_of = (parsed[0], sess.user_id) if sess else None
                    sessions.revoke(db, parsed[0], "refresh_reuse")
        if ok_row is not None:
            user = db.get(UserRow, ok_row.user_id)
            if user is None or user.status != "active":
                sessions.revoke(db, ok_row.id, "user_inactive")
                ok_row = None
            else:
                try:
                    data, tenant, _r = _login_data(db, user, session_id=ok_row.id, preferred_tenant=ok_row.tenant_id)
                    ok_row.tenant_id = tenant
                    sid, uid = ok_row.id, user.id
                except ApiError:
                    sessions.revoke(db, ok_row.id, "no_memberships")
                    ok_row = None
    if ok_row is None:
        if reuse_of:
            u_tenant = _tenant_of_user(reuse_of[1])
            if u_tenant:
                audit.record_independent(tenant_id=u_tenant, actor=reuse_of[1], action="auth.refresh_reuse_detected", resource=f"session:{reuse_of[0]}",
                                         correlation_id=rid, result="failure", source_ip=ip, details={"action": "session revoked"})
        _clear_refresh_cookie(response)
        raise ApiError("AUTHENTICATION_REQUIRED", "Invalid or expired session")
    if new is not None:
        _set_refresh_cookie(response, sid, new)
    _ = uid
    return {"data": data, "meta": {"request_id": rid}}


class LogoutData(BaseModel):
    ok: bool = True
    end_session_url: str | None = None  # RP-initiated logout at the IdP, when the session came from OIDC and the IdP supports it


@router.post("/auth/logout", response_model=Envelope[LogoutData])
def logout(request: Request, response: Response) -> dict:
    """End the session: revoke the server-side session (so the access token stops working at once) and clear the cookie. Idempotent."""
    rid = getattr(request.state, "request_id", "req_unknown")
    ip = request.client.host if request.client else "-"
    sid: str | None = None
    uid: str | None = None
    parsed = sessions.parse_cookie(request.cookies.get(sessions.COOKIE_NAME))
    if parsed:
        if not _origin_ok(request):
            raise ApiError("AUTHENTICATION_REQUIRED", "Invalid or expired session")
        sid = parsed[0]
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        try:
            claims = decode_token(auth_header.split(" ", 1)[1].strip(), secret=jwt_secret())
            sid, uid = claims.sid or sid, claims.sub
        except TokenError:
            pass  # an expired token must still be able to log out via its cookie
    method = None
    tenant = None
    with system_session() as db:
        if sid:
            row = db.get(AuthSessionRow, sid)
            if row is not None and (uid is None or row.user_id == uid):
                uid, method = row.user_id, row.method
                u = db.get(UserRow, row.user_id)
                tenant = u.default_tenant_id if u else None
                sessions.revoke(db, sid, "logout")
    _clear_refresh_cookie(response)
    if uid and tenant:
        audit.record_independent(tenant_id=tenant, actor=uid, action="auth.logout", resource=f"session:{sid}", correlation_id=rid, source_ip=ip, details={})
    end_url = None
    if method == "oidc" and oidc.enabled():
        try:
            end = oidc.metadata().get("end_session_endpoint")
            if end:
                end_url = f"{end}?client_id={get_settings().oidc_client_id}"
        except ApiError:
            pass
    return {"data": LogoutData(end_session_url=end_url), "meta": {"request_id": rid}}


@router.post("/auth/switch-tenant", response_model=Envelope[SwitchData])
def switch_tenant(body: SwitchRequest, ctx: RequestContext = Depends(current)) -> dict:
    m = ctx.db.execute(
        select(MembershipRow, TenantRow)
        .join(TenantRow, TenantRow.id == MembershipRow.tenant_id)
        .where(MembershipRow.user_id == ctx.user_id, MembershipRow.tenant_id == body.tenant_id, MembershipRow.status == "active", TenantRow.status == "active")
    ).first()
    if m is None:  # unknown and not-a-member are indistinguishable
        ctx.deferred_audits.append(dict(action="auth.switch_tenant", resource="tenant:-", result="denied", details={}))
        raise ApiError("TENANT_SCOPE_INVALID", "You do not have access to that tenant")
    tenant, role = tenant_out(m.TenantRow), m.MembershipRow.role
    token = issue_token(secret=jwt_secret(), user_id=ctx.user_id, tenant_id=tenant.id, role=role, ttl_s=get_settings().jwt_ttl_s,
                        session_id=ctx.session_id)
    if ctx.session_id:
        sess = ctx.db.get(AuthSessionRow, ctx.session_id)
        if sess is not None:
            sess.tenant_id = tenant.id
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
    if user is not None and user.source == "oidc":  # no local password: re-authentication happens at the identity provider
        raise ApiError("VALIDATION_ERROR", "This account signs in through your identity provider; re-authenticate with POST /v1/auth/oidc/reauth")
    ok_pw = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)
    if user is None or not ok_pw:
        ctx.deferred_audits.append(dict(action="auth.reauth", resource=f"user:{ctx.user_id}", result="failure", details={}))
        raise ApiError("AUTHENTICATION_REQUIRED", "Password is incorrect")
    token, exp = issue_reauth_token(secret=jwt_secret(), user_id=ctx.user_id, tenant_id=ctx.tenant_id)
    ctx.audit("auth.reauth", f"user:{ctx.user_id}", {"ttl_s": REAUTH_TTL_S})
    return ok(ctx, ReauthData(reauth_token=token, expires_at=datetime.fromtimestamp(exp, UTC)))


REAUTH_MAX_AUTH_AGE_S = 120  # the IdP must have authenticated the user this recently (prompt=login&max_age=0 forces it)


@router.post("/auth/oidc/reauth", response_model=Envelope[ReauthData])
def oidc_reauth(body: OidcCallback, ctx: RequestContext = Depends(current)) -> dict:
    """OIDC re-authentication: the console re-runs the authorization request with ``prompt=login&max_age=0`` and posts the new code here.
    The ID token must belong to the SAME linked identity and carry a fresh ``auth_time``; then a 5 minute reauth token is issued."""
    _rate_limit(f"reauth|{ctx.user_id}")
    user = ctx.db.get(UserRow, ctx.user_id)
    if user is None or not user.oidc_subject:
        raise ApiError("VALIDATION_ERROR", "This account has no linked identity provider login; use POST /v1/auth/reauth with your password")
    try:
        claims = _verified_claims(body, max_auth_age_s=REAUTH_MAX_AUTH_AGE_S)
    except oidc.OidcError as e:
        ctx.deferred_audits.append(dict(action="auth.reauth", resource=f"user:{ctx.user_id}", result="failure", details={"reason": e.reason[:60]}))
        raise
    if claims["sub"] != user.oidc_subject or (get_settings().oidc_issuer or "").rstrip("/") != (user.oidc_issuer or ""):
        ctx.deferred_audits.append(dict(action="auth.reauth", resource=f"user:{ctx.user_id}", result="failure", details={"reason": "subject_mismatch"}))
        raise oidc.OidcError("subject_mismatch")
    if ctx.session_id:
        sess = ctx.db.get(AuthSessionRow, ctx.session_id)
        if sess is not None:
            sess.auth_time = oidc.to_datetime(claims.get("auth_time")) or utcnow()
    token, exp = issue_reauth_token(secret=jwt_secret(), user_id=ctx.user_id, tenant_id=ctx.tenant_id)
    ctx.audit("auth.reauth", f"user:{ctx.user_id}", {"ttl_s": REAUTH_TTL_S, "method": "oidc"})
    return ok(ctx, ReauthData(reauth_token=token, expires_at=datetime.fromtimestamp(exp, UTC)))


@router.get("/me", response_model=Envelope[MeData])
def me(ctx: RequestContext = Depends(current)) -> dict:
    tenant = ctx.db.get(TenantRow, ctx.tenant_id)
    user = ctx.db.get(UserRow, ctx.user_id)
    assert tenant is not None and user is not None
    portal = None
    if ctx.role == "customer_viewer":
        from triagepilot_api.db.models import TenantPolicyRow

        policy = ctx.db.get(TenantPolicyRow, ctx.tenant_id)
        portal = PortalInfo(comments_enabled=bool(policy and policy.portal_comments))
    return ok(ctx, MeData(user=user_out(user, ctx.role), tenant=tenant_out(tenant),
                          permissions=sorted(p.value for p in ctx.permissions), portal=portal))
