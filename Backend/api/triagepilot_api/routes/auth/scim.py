"""SCIM 2.0 provisioning (RFC 7643/7644): ``/scim/v2/Users`` and ``/scim/v2/Groups``, authenticated by a per-tenant bearer token.

* The token is ``tpscim.<tenant>.<id>.<secret>``. The tenant is read from it only to open the right (RLS-scoped) session; the secret is
  then checked in constant time against the stored SHA-256. Everything the token does is confined to that tenant and audited as
  ``scim:<token id>``. A token never acts through the normal user API and the normal API never accepts one.
* Groups are the tenant's ROLES (``grp_<role>``): adding a user to a group gives them that role, removing them disables their access.
  Creating a group that names a role is idempotent (many IdPs always POST first).
* SCIM can only change users it created (``source=scim``). People an admin created or who signed in through OIDC are visible but
  read-only here, so a leaked token cannot demote or lock out the human administrators. Granting ``admin`` needs a token that was
  created with ``allow_admin``. The last administrator can never be removed, by anyone.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterator
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from sqlalchemy import func, select

from triagepilot.telemetry import utcnow
from triagepilot_api.auth import users_admin as ua
from triagepilot_api.auth.request_context import RequestContext
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.errors import ApiError
from triagepilot_api.core.rate_limit import limit_ip
from triagepilot_api.db.base import session_factory
from triagepilot_api.db.models import MembershipRow, ScimTokenRow, TenantRow, UserRow
from triagepilot_api.trust import audit

SCHEMA_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCHEMA_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCHEMA_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
SCHEMA_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
SCHEMA_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
MEDIA = "application/scim+json"
MAX_COUNT = 100


class ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None):
        super().__init__(detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type


def _error(status: int, detail: str, scim_type: str | None = None) -> JSONResponse:
    body: dict[str, Any] = {"schemas": [SCHEMA_ERROR], "status": str(status), "detail": detail}
    if scim_type:
        body["scimType"] = scim_type
    return JSONResponse(body, status_code=status, media_type=MEDIA, headers={"Cache-Control": "no-store"})


def _json(data: dict[str, Any], status: int = 200, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(data, status_code=status, media_type=MEDIA, headers={"Cache-Control": "no-store", **(headers or {})})


class ScimRoute(APIRoute):
    """Commit after success, roll back on any error, and render every failure as a SCIM error document (never the API's own envelope)."""

    def get_route_handler(self):  # noqa: ANN201
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            try:
                response = await original(request)
            except (ScimError, ApiError, RequestValidationError) as exc:
                ctx: RequestContext | None = getattr(request.state, "ctx", None)
                if ctx is not None:
                    await run_in_threadpool(ctx.db.rollback)
                    await run_in_threadpool(ctx.flush_deferred_audits)
                if isinstance(exc, ScimError):
                    return _error(exc.status, exc.detail, exc.scim_type)
                if isinstance(exc, RequestValidationError):
                    return _error(400, "The request body is not valid", "invalidSyntax")
                return _error(exc.status, exc.message)
            except Exception:
                ctx = getattr(request.state, "ctx", None)
                if ctx is not None:
                    await run_in_threadpool(ctx.db.rollback)
                raise
            ctx = getattr(request.state, "ctx", None)
            if ctx is not None:
                try:
                    await run_in_threadpool(ctx.db.commit)
                except Exception:
                    await run_in_threadpool(ctx.db.rollback)
                    raise
            return response

        return handler


router = APIRouter(route_class=ScimRoute, prefix="/scim/v2", tags=["scim"], dependencies=[Depends(limit_ip("scim"))])


# ------------------------------------------------------------------ authentication


class ScimCtx(RequestContext):
    """A RequestContext whose 'user' is the token. It holds no role, so the normal permission checks can never pass for it."""

    token: ScimTokenRow | None = None


def _parse(header: str) -> tuple[str, str, str]:
    scheme, _, raw = header.partition(" ")
    parts = raw.strip().split(".")
    if scheme.lower() != "bearer" or len(parts) != 4 or parts[0] != "tpscim" or not all(parts[1:]):
        raise ScimError(401, "Authentication required")
    return parts[1], parts[2], parts[3]


def scim_auth(request: Request) -> Iterator[ScimCtx]:
    tenant_id, token_id, secret = _parse(request.headers.get("authorization", ""))
    db = session_factory()()
    db.info["tenant_id"] = tenant_id
    try:
        row = db.execute(select(ScimTokenRow).where(ScimTokenRow.id == token_id, ScimTokenRow.tenant_id == tenant_id)).scalar_one_or_none()
        tenant = db.get(TenantRow, tenant_id) if row is not None else None
        good = row is not None and hmac.compare_digest(row.token_hash, hashlib.sha256(secret.encode()).hexdigest())
        if row is None or not good or row.revoked_at is not None or tenant is None or tenant.status != "active":
            if row is not None:  # a real token id with a bad secret/revoked: leave a trail (never for made-up tenants/ids)
                reason = "revoked" if (row.revoked_at is not None and good) else "bad_token"  # read BEFORE the rollback expires the row
                db.rollback()  # release the (SQLite) write lock before the independent audit transaction opens
                audit.record_independent(tenant_id=tenant_id, actor=f"scim:{token_id}", action="scim.auth_failed", resource=f"scim_token:{token_id}",
                                         correlation_id=getattr(request.state, "request_id", "req_unknown"), result="denied",
                                         source_ip=request.client.host if request.client else None, details={"reason": reason})
            raise ScimError(401, "Authentication required")
        now = utcnow()
        if row.last_used_at is None or (now - row.last_used_at).total_seconds() > 60:
            row.last_used_at = now
        ctx = ScimCtx(db=db, request_id=getattr(request.state, "request_id", "req_unknown"), source_ip=request.client.host if request.client else None,
                      user_id=f"scim:{token_id}", tenant_id=tenant_id, role="scim")
        ctx.token = row
        request.state.ctx = ctx
        yield ctx
    finally:
        db.close()


# ------------------------------------------------------------------ resources


def _base(request: Request) -> str:
    return (get_settings().public_url or str(request.base_url)).rstrip("/")


def group_id(role: str) -> str:
    return f"grp_{role}"


def _user_res(request: Request, user: UserRow, m: MembershipRow) -> dict[str, Any]:
    v = ua.view(user, m)
    res: dict[str, Any] = {
        "schemas": [SCHEMA_USER], "id": user.id, "userName": user.email, "displayName": user.display_name,
        "name": {"formatted": user.display_name}, "emails": [{"value": user.email, "type": "work", "primary": True}],
        "active": v["status"] == "active", "roles": [{"value": m.role, "primary": True}],
        "groups": [{"value": group_id(m.role), "display": m.role, "$ref": f"{_base(request)}/scim/v2/Groups/{group_id(m.role)}"}],
        "meta": {"resourceType": "User", "created": user.created_at.isoformat() if user.created_at else None,
                 "location": f"{_base(request)}/scim/v2/Users/{user.id}"},
    }
    if m.scim_external_id:
        res["externalId"] = m.scim_external_id
    return res


def _group_res(request: Request, ctx: RequestContext, role: str) -> dict[str, Any]:
    rows = ctx.db.execute(select(UserRow, MembershipRow).join(MembershipRow, MembershipRow.user_id == UserRow.id)
                          .where(MembershipRow.tenant_id == ctx.tenant_id, MembershipRow.role == role).order_by(UserRow.email)).all()
    base = _base(request)
    return {"schemas": [SCHEMA_GROUP], "id": group_id(role), "displayName": role,
            "members": [{"value": r.UserRow.id, "display": r.UserRow.email, "type": "User", "$ref": f"{base}/scim/v2/Users/{r.UserRow.id}"} for r in rows],
            "meta": {"resourceType": "Group", "location": f"{base}/scim/v2/Groups/{group_id(role)}"}}


def _list(resources: list[dict[str, Any]], total: int, start: int) -> JSONResponse:
    return _json({"schemas": [SCHEMA_LIST], "totalResults": total, "startIndex": start, "itemsPerPage": len(resources), "Resources": resources})


_FILTER = re.compile(r'^\s*([A-Za-z][A-Za-z0-9_.]*)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$', re.I)


def _filter(raw: str | None) -> tuple[str, str] | None:
    if not raw:
        return None
    m = _FILTER.match(raw)
    if not m:
        raise ScimError(400, "Only the form attribute eq \"value\" is supported", "invalidFilter")
    return m.group(1).lower(), m.group(2).replace('\\"', '"')


def _paging(request: Request) -> tuple[int, int]:
    try:
        start = max(1, int(request.query_params.get("startIndex", "1")))
        count = min(MAX_COUNT, max(0, int(request.query_params.get("count", str(MAX_COUNT)))))
    except ValueError:
        raise ScimError(400, "startIndex and count must be integers", "invalidValue") from None
    return start, count


# ------------------------------------------------------------------ rules for what a token may touch


def _scim_user(ctx: ScimCtx, tenant_user: tuple[UserRow, MembershipRow]) -> tuple[UserRow, MembershipRow]:
    user, m = tenant_user
    if user.source != "scim":
        raise ScimError(403, "This user is managed outside SCIM and cannot be changed here", "mutability")
    return user, m


def _may_grant(ctx: ScimCtx, role: str, current_role: str | None = None) -> None:
    if role not in ua.SCIM_ROLES:
        raise ScimError(400, f"Unknown role '{role}'. Roles: {', '.join(ua.SCIM_ROLES)}", "invalidValue")
    if "admin" in (role, current_role) and not (ctx.token and ctx.token.allow_admin):
        raise ScimError(403, "This SCIM token may not grant or remove the admin role", "mutability")


def _subject(ctx: ScimCtx) -> ua.Subject:
    return ua.Subject("", ctx.user_id)


def _find(ctx: ScimCtx, user_id: str) -> tuple[UserRow, MembershipRow]:
    try:
        return ua.get(ctx.db, ctx.tenant_id, user_id, for_update=True)
    except ApiError:
        raise ScimError(404, "User not found") from None


def _guard_errors(fn, *a, **kw):  # noqa: ANN001, ANN002, ANN003, ANN202
    """Last-admin and similar refusals become SCIM 409/400 errors."""
    try:
        return fn(*a, **kw)
    except ApiError as e:
        if e.code == "CONFLICT":
            raise ScimError(409, e.message, "mutability") from None
        if e.code == "VALIDATION_ERROR":
            raise ScimError(400, e.message, "invalidValue") from None
        raise


# ------------------------------------------------------------------ attribute handling


def _truthy(v: Any) -> bool:  # noqa: ANN401
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):  # Azure AD sends the strings "True"/"False"
        return v.strip().lower() == "true"
    raise ScimError(400, "active must be a boolean", "invalidValue")


def _display_from(body: dict[str, Any]) -> str | None:
    if isinstance(body.get("displayName"), str) and body["displayName"].strip():
        return body["displayName"].strip()
    name = body.get("name")
    if isinstance(name, dict):
        if isinstance(name.get("formatted"), str) and name["formatted"].strip():
            return name["formatted"].strip()
        joined = " ".join(str(name.get(k)).strip() for k in ("givenName", "familyName") if name.get(k))
        if joined:
            return joined
    return None


def _email_from(body: dict[str, Any]) -> str:
    user_name = body.get("userName")
    if isinstance(user_name, str) and "@" in user_name:
        return user_name
    emails = body.get("emails")
    if isinstance(emails, list):
        primary = next((e for e in emails if isinstance(e, dict) and e.get("primary")), None) or next((e for e in emails if isinstance(e, dict)), None)
        if primary and isinstance(primary.get("value"), str):
            return primary["value"]
    raise ScimError(400, "userName must be the user's e-mail address", "invalidValue")


def _role_from(body: dict[str, Any]) -> str | None:
    roles = body.get("roles")
    if roles is None:
        return None
    if isinstance(roles, list):
        vals = [r.get("value") if isinstance(r, dict) else r for r in roles]
        picked = next((r for r in roles if isinstance(r, dict) and r.get("primary")), None)
        v = picked.get("value") if picked else (vals[0] if vals else None)
        if isinstance(v, str):
            return v
    raise ScimError(400, "roles must be a list of {value}", "invalidValue")


# ------------------------------------------------------------------ Users


@router.get("/Users")
def list_users(request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    flt = _filter(request.query_params.get("filter"))
    start, count = _paging(request)
    stmt = select(UserRow, MembershipRow).join(MembershipRow, MembershipRow.user_id == UserRow.id).where(MembershipRow.tenant_id == ctx.tenant_id)
    if flt:
        attr, val = flt
        if attr in ("username", "emails.value"):
            stmt = stmt.where(func.lower(UserRow.email) == val.lower())
        elif attr == "id":
            stmt = stmt.where(UserRow.id == val)
        elif attr == "externalid":
            stmt = stmt.where(MembershipRow.scim_external_id == val)
        elif attr == "displayname":
            stmt = stmt.where(func.lower(UserRow.display_name) == val.lower())
        else:
            raise ScimError(400, f"Filtering on '{attr}' is not supported", "invalidFilter")
    total = ctx.db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = ctx.db.execute(stmt.order_by(UserRow.email).offset(start - 1).limit(count)).all() if count else []
    return _list([_user_res(request, r.UserRow, r.MembershipRow) for r in rows], total, start)


@router.get("/Users/{user_id}")
def get_user(user_id: str, request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    try:
        user, m = ua.get(ctx.db, ctx.tenant_id, user_id)
    except ApiError:
        raise ScimError(404, "User not found") from None
    return _json(_user_res(request, user, m))


@router.post("/Users")
async def create_user(request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    body = await _body(request)
    return await run_in_threadpool(_create_user, request, ctx, body)


def _create_user(request: Request, ctx: ScimCtx, body: dict[str, Any]) -> Response:
    email = _guard_errors(ua.normalize_email, _email_from(body))
    role = _role_from(body) or (ctx.token.default_role if ctx.token else "analyst_l1")
    _may_grant(ctx, role)
    active = _truthy(body["active"]) if "active" in body else True
    ext = body.get("externalId") if isinstance(body.get("externalId"), str) else None
    try:
        user, m = ua.create(ctx.db, ctx.tenant_id, email=email, display_name=_display_from(body) or email, role=role, source="scim",
                            external_id=ext, active=active)
    except ApiError as e:
        if e.code == "CONFLICT":
            raise ScimError(409, "A user with that userName already exists", "uniqueness") from None
        raise
    ctx.audit("scim.user.create", f"user:{user.id}", {"email": user.email, "role": role, "active": active})
    return _json(_user_res(request, user, m), 201, {"Location": f"{_base(request)}/scim/v2/Users/{user.id}"})


async def _body(request: Request) -> dict[str, Any]:
    try:
        data = await request.json()
    except ValueError:
        raise ScimError(400, "The request body is not valid JSON", "invalidSyntax") from None
    if not isinstance(data, dict):
        raise ScimError(400, "The request body must be a JSON object", "invalidSyntax")
    return data


def _apply_attrs(ctx: ScimCtx, user: UserRow, m: MembershipRow, attrs: dict[str, Any], *, replace_all: bool) -> list[str]:
    """Apply known attributes; returns what changed. ``replace_all`` (PUT) resets absent optional values."""
    changed: list[str] = []
    who = _subject(ctx)
    if any(k in attrs for k in ("userName", "emails")):
        new_email = _guard_errors(ua.normalize_email, _email_from(attrs))
        if new_email != user.email:
            if ctx.db.execute(select(UserRow.id).where(UserRow.email == new_email, UserRow.id != user.id)).first():
                raise ScimError(409, "A user with that userName already exists", "uniqueness")
            user.email = new_email
            changed.append("userName")
    disp = _display_from(attrs)
    if disp and disp != user.display_name:
        user.display_name = disp[:200]
        changed.append("displayName")
    if "externalId" in attrs and (attrs["externalId"] if isinstance(attrs["externalId"], str) else None) != m.scim_external_id:
        m.scim_external_id = attrs["externalId"] if isinstance(attrs["externalId"], str) else None
        changed.append("externalId")
    role = _role_from(attrs) if "roles" in attrs else (None if not replace_all else (ctx.token.default_role if ctx.token else "analyst_l1"))
    if role is not None and role != m.role:
        _may_grant(ctx, role, m.role)
        _guard_errors(ua.set_role, ctx.db, ctx.tenant_id, who, user, m, role, from_idp=True)
        ctx.audit("scim.user.role_change", f"user:{user.id}", {"to": role})
        changed.append("roles")
    if "active" in attrs:
        want = "active" if _truthy(attrs["active"]) else "disabled"
        if want != m.status:
            if m.role == "admin" and not (ctx.token and ctx.token.allow_admin):
                raise ScimError(403, "This SCIM token may not change an administrator's access", "mutability")
            _guard_errors(ua.set_status, ctx.db, ctx.tenant_id, who, user, m, want)
            ctx.audit("scim.user.status_change", f"user:{user.id}", {"status": want})
            changed.append("active")
    ctx.db.flush()
    return changed


@router.put("/Users/{user_id}")
async def replace_user(user_id: str, request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    body = await _body(request)
    return await run_in_threadpool(_replace_user, user_id, request, ctx, body)


def _replace_user(user_id: str, request: Request, ctx: ScimCtx, body: dict[str, Any]) -> Response:
    user, m = _scim_user(ctx, _find(ctx, user_id))
    changed = _apply_attrs(ctx, user, m, body, replace_all=True)
    if changed:
        ctx.audit("scim.user.update", f"user:{user.id}", {"fields": changed})
    return _json(_user_res(request, user, m))


def _patch_to_attrs(ops: list[Any]) -> dict[str, Any]:
    """Fold PatchOp operations into one attribute dict (the last write per attribute wins)."""
    attrs: dict[str, Any] = {}
    for op in ops:
        if not isinstance(op, dict) or not isinstance(op.get("op"), str):
            raise ScimError(400, "Each operation needs an 'op'", "invalidSyntax")
        verb = op["op"].lower()
        if verb not in ("add", "replace", "remove"):
            raise ScimError(400, f"Unsupported op '{op['op']}'", "invalidSyntax")
        path = op.get("path")
        value = op.get("value")
        if path is None:
            if not isinstance(value, dict):
                raise ScimError(400, "An operation without a path needs an object value", "invalidSyntax")
            for k, v in value.items():
                _fold(attrs, "replace" if verb == "replace" else verb, k, v)
        else:
            _fold(attrs, verb, str(path), value)
    return attrs


_ATTR = {"active": "active", "username": "userName", "displayname": "displayName", "externalid": "externalId", "roles": "roles", "emails": "emails",
         "name.formatted": "name.formatted", "name.givenname": "name.givenName", "name.familyname": "name.familyName"}


def _fold(attrs: dict[str, Any], verb: str, path: str, value: Any) -> None:  # noqa: ANN401
    p = path.strip()
    base = re.sub(r"\[[^\]]*\]", "", p).lower()  # emails[type eq "work"].value -> emails.value
    if base.startswith("emails"):
        base = "emails"
    if base.startswith("roles"):
        base = "roles"
    if base in ("groups", "id", "meta") or base.startswith("urn:"):
        if base == "groups" or base in ("id", "meta"):
            return  # read-only: ignored, as the RFC allows
        return  # enterprise extension and other schemas: not stored
    key = _ATTR.get(base)
    if key is None:
        if base.startswith("name"):
            return
        raise ScimError(400, f"Unsupported path '{path}'", "noTarget")
    if verb == "remove":
        if key == "roles":
            attrs["roles"] = []  # back to the token's default role handled by the caller
        elif key == "externalId":
            attrs["externalId"] = None
        return
    if key.startswith("name."):
        attrs.setdefault("name", {})[key.split(".", 1)[1]] = value
    elif key == "emails":
        attrs["emails"] = value if isinstance(value, list) else [{"value": value, "primary": True}]
    elif key == "roles" and isinstance(value, str):
        attrs["roles"] = [{"value": value}]
    else:
        attrs[key] = value


@router.patch("/Users/{user_id}")
async def patch_user(user_id: str, request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    body = await _body(request)
    return await run_in_threadpool(_patch_user, user_id, request, ctx, body)


def _patch_user(user_id: str, request: Request, ctx: ScimCtx, body: dict[str, Any]) -> Response:
    ops = body.get("Operations")
    if not isinstance(ops, list) or not ops:
        raise ScimError(400, "Operations is required", "invalidSyntax")
    user, m = _scim_user(ctx, _find(ctx, user_id))
    attrs = _patch_to_attrs(ops)
    if attrs.get("roles") == []:
        attrs["roles"] = [{"value": ctx.token.default_role if ctx.token else "analyst_l1"}]
    changed = _apply_attrs(ctx, user, m, attrs, replace_all=False)
    if changed:
        ctx.audit("scim.user.update", f"user:{user.id}", {"fields": changed})
    return _json(_user_res(request, user, m))


@router.delete("/Users/{user_id}")
def delete_user(user_id: str, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    user, m = _scim_user(ctx, _find(ctx, user_id))
    if m.role == "admin" and not (ctx.token and ctx.token.allow_admin):
        raise ScimError(403, "This SCIM token may not remove an administrator", "mutability")
    _guard_errors(ua.remove, ctx.db, ctx.tenant_id, _subject(ctx), user, m)
    ctx.audit("scim.user.delete", f"user:{user_id}", {"email": user.email})
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ Groups (= roles)


def _role_of_group(gid: str) -> str:
    if not gid.startswith("grp_") or gid[4:] not in ua.SCIM_ROLES:
        raise ScimError(404, "Group not found")
    return gid[4:]


@router.get("/Groups")
def list_groups(request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    flt = _filter(request.query_params.get("filter"))
    roles = list(ua.SCIM_ROLES)
    if flt:
        attr, val = flt
        if attr == "displayname":
            roles = [r for r in roles if r.lower() == val.lower()]
        elif attr == "id":
            roles = [r for r in roles if group_id(r) == val]
        else:
            raise ScimError(400, f"Filtering on '{attr}' is not supported", "invalidFilter")
    start, count = _paging(request)
    page = roles[start - 1:start - 1 + count]
    return _list([_group_res(request, ctx, r) for r in page], len(roles), start)


@router.get("/Groups/{gid}")
def get_group(gid: str, request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    return _json(_group_res(request, ctx, _role_of_group(gid)))


def _member_ids(value: Any) -> list[str]:  # noqa: ANN401
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    out = []
    for it in items:
        v = it.get("value") if isinstance(it, dict) else it
        if not isinstance(v, str) or not v:
            raise ScimError(400, "members must be [{value: <user id>}]", "invalidValue")
        out.append(v)
    return out


def _add_member(ctx: ScimCtx, role: str, uid: str) -> None:
    _may_grant(ctx, role)
    user, m = _scim_user(ctx, _find(ctx, uid))
    if m.role != role:
        _may_grant(ctx, role, m.role)
        _guard_errors(ua.set_role, ctx.db, ctx.tenant_id, _subject(ctx), user, m, role, from_idp=True)
        ctx.audit("scim.group.member_add", f"user:{uid}", {"role": role})


def _remove_member(ctx: ScimCtx, role: str, uid: str) -> None:
    user, m = _scim_user(ctx, _find(ctx, uid))
    if m.role != role:
        return  # not in this group: nothing to remove
    _may_grant(ctx, role, role) if role == "admin" else None
    if m.status != "disabled":
        _guard_errors(ua.set_status, ctx.db, ctx.tenant_id, _subject(ctx), user, m, "disabled")  # leaving the group ends access
        ctx.audit("scim.group.member_remove", f"user:{uid}", {"role": role})


@router.post("/Groups")
async def create_group(request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    body = await _body(request)
    return await run_in_threadpool(_create_group, request, ctx, body)


def _create_group(request: Request, ctx: ScimCtx, body: dict[str, Any]) -> Response:
    name = body.get("displayName")
    if not isinstance(name, str) or name not in ua.SCIM_ROLES:
        raise ScimError(400, f"Groups are the tenant's roles; displayName must be one of: {', '.join(ua.SCIM_ROLES)}", "invalidValue")
    for uid in _member_ids(body.get("members")):
        _add_member(ctx, name, uid)
    return _json(_group_res(request, ctx, name), 201, {"Location": f"{_base(request)}/scim/v2/Groups/{group_id(name)}"})


@router.patch("/Groups/{gid}")
async def patch_group(gid: str, request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    body = await _body(request)
    return await run_in_threadpool(_patch_group, gid, request, ctx, body)


def _patch_group(gid: str, request: Request, ctx: ScimCtx, body: dict[str, Any]) -> Response:
    role = _role_of_group(gid)
    ops = body.get("Operations")
    if not isinstance(ops, list) or not ops:
        raise ScimError(400, "Operations is required", "invalidSyntax")
    for op in ops:
        verb = str(op.get("op", "")).lower() if isinstance(op, dict) else ""
        path = str(op.get("path") or "") if isinstance(op, dict) else ""
        value = op.get("value") if isinstance(op, dict) else None
        if verb not in ("add", "replace", "remove"):
            raise ScimError(400, "Unsupported op", "invalidSyntax")
        if path.lower().startswith("members"):
            m = re.search(r'value\s+eq\s+"([^"]+)"', path, re.I)
            ids = [m.group(1)] if m else _member_ids(value)
            if verb == "add":
                for uid in ids:
                    _add_member(ctx, role, uid)
            elif verb == "remove":
                for uid in ids:
                    _remove_member(ctx, role, uid)
            else:
                _replace_members(ctx, role, ids)
        elif path.lower() == "displayname" or (not path and isinstance(value, dict) and set(value) <= {"displayName", "id", "externalId"}):
            continue  # a group's name is its role: renames are accepted and ignored
        elif not path and isinstance(value, dict) and "members" in value:
            _replace_members(ctx, role, _member_ids(value["members"])) if verb == "replace" else [_add_member(ctx, role, u) for u in _member_ids(value["members"])]
        else:
            raise ScimError(400, f"Unsupported path '{path}'", "noTarget")
    return _json(_group_res(request, ctx, role))


def _replace_members(ctx: ScimCtx, role: str, ids: list[str]) -> None:
    current = set(ctx.db.execute(select(MembershipRow.user_id).join(UserRow, UserRow.id == MembershipRow.user_id)
                                 .where(MembershipRow.tenant_id == ctx.tenant_id, MembershipRow.role == role, UserRow.source == "scim")).scalars())  # people SCIM does not manage are left alone
    for uid in ids:
        _add_member(ctx, role, uid)
    for uid in current - set(ids):
        _remove_member(ctx, role, uid)


@router.put("/Groups/{gid}")
async def replace_group(gid: str, request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    body = await _body(request)
    return await run_in_threadpool(_replace_group, gid, request, ctx, body)


def _replace_group(gid: str, request: Request, ctx: ScimCtx, body: dict[str, Any]) -> Response:
    role = _role_of_group(gid)
    _replace_members(ctx, role, _member_ids(body.get("members")))
    return _json(_group_res(request, ctx, role))


@router.delete("/Groups/{gid}")
def delete_group(gid: str, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    _role_of_group(gid)
    raise ScimError(403, "Groups are the tenant's roles and cannot be deleted", "mutability")


# ------------------------------------------------------------------ discovery


@router.get("/ServiceProviderConfig")
def service_provider_config(ctx: ScimCtx = Depends(scim_auth)) -> Response:
    return _json({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": True}, "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": True, "maxResults": MAX_COUNT}, "changePassword": {"supported": False},
        "sort": {"supported": False}, "etag": {"supported": False},
        "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token", "description": "Per-tenant SCIM token", "primary": True}],
    })


@router.get("/ResourceTypes")
def resource_types(request: Request, ctx: ScimCtx = Depends(scim_auth)) -> Response:
    return _list([
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User", "endpoint": "/Users", "schema": SCHEMA_USER},
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SCHEMA_GROUP},
    ], 2, 1)


@router.get("/Schemas")
def schemas(ctx: ScimCtx = Depends(scim_auth)) -> Response:
    return _list([{"id": SCHEMA_USER, "name": "User", "description": "User"}, {"id": SCHEMA_GROUP, "name": "Group", "description": "Group (a role)"}], 2, 1)
