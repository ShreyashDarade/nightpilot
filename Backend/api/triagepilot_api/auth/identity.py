"""User identity provisioning for external sign-in (OIDC now, SCIM later): link, create, sync memberships. Never touches passwords."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.oidc import Access, OidcError
from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.db.models import MembershipRow, TenantRow, UserRow


def active_tenant_ids(db: Session) -> list[str]:
    return sorted(db.execute(select(TenantRow.id).where(TenantRow.status == "active")).scalars())


def expand(access: Access, db: Session) -> dict[str, str]:
    """Resolve the '*' wildcard (an MSSP operator mapped to every tenant) to the tenants that exist and are active."""
    active = set(active_tenant_ids(db))
    out: dict[str, str] = {}
    for tid, role in access.tenants.items():
        if tid == "*":
            for t in active:
                out.setdefault(t, role)
        elif tid in active:
            out[tid] = role
    return out


def memberships_of(db: Session, user_id: str, *, active_only: bool = False) -> dict[str, str]:
    stmt = select(MembershipRow).where(MembershipRow.user_id == user_id)
    if active_only:
        stmt = stmt.where(MembershipRow.status == "active")
    return {m.tenant_id: m.role for m in db.execute(stmt).scalars()}


def provision_oidc_user(db: Session, claims: dict[str, Any], access: Access, issuer: str, settings: Settings | None = None) -> UserRow:
    """The user for a VERIFIED ID token: linked by (issuer, sub); else a pre-provisioned user adopted by VERIFIED e-mail; else created
    (only when the token's groups grant access). Raises OidcError when the person must not get in. Memberships of OIDC-managed users follow
    the groups on every login; a linked local/SCIM user keeps the memberships it already has."""
    s = settings or get_settings()
    sub = claims["sub"]
    email = str(claims.get("email") or "").strip().lower()
    name = str(claims.get("name") or claims.get("preferred_username") or email or sub)[:200]
    tenants = expand(access, db)
    now = utcnow()
    user = db.execute(select(UserRow).where(UserRow.oidc_issuer == issuer, UserRow.oidc_subject == sub)).scalar_one_or_none()
    if user is None and email:
        existing = db.execute(select(UserRow).where(UserRow.email == email)).scalar_one_or_none()
        if existing is not None:
            if existing.oidc_subject is not None:
                raise OidcError("email_belongs_to_another_identity")  # never let a second IdP identity take over an account
            if claims.get("email_verified") is True and s.oidc_link_existing_by_email:
                existing.oidc_issuer, existing.oidc_subject = issuer, sub
                user = existing
            else:
                raise OidcError("email_exists_unverified_or_linking_disabled")
    if user is None:
        if not tenants:
            raise OidcError("no_mapped_groups")
        if not email:
            raise OidcError("no_email_claim")
        first = sorted(tenants)[0]
        user = UserRow(id=new_id("usr"), email=email, display_name=name, password_hash="!", default_tenant_id=first, status="active",
                       source="oidc", oidc_issuer=issuer, oidc_subject=sub, created_at=now)
        db.add(user)
        db.flush()
    if user.status != "active":
        raise OidcError("user_disabled")
    if user.source == "oidc":
        user.display_name = name or user.display_name
        user.is_platform = access.platform
        current = memberships_of(db, user.id)
        for tid, role in tenants.items():  # groups are the source of truth for OIDC-managed users
            if tid not in current:
                db.add(MembershipRow(user_id=user.id, tenant_id=tid, role=role))
            elif current[tid] != role:
                db.execute(select(MembershipRow).where(MembershipRow.user_id == user.id, MembershipRow.tenant_id == tid)).scalar_one().role = role
        for tid in set(current) - set(tenants):
            db.delete(db.execute(select(MembershipRow).where(MembershipRow.user_id == user.id, MembershipRow.tenant_id == tid)).scalar_one())
        if tenants and user.default_tenant_id not in tenants:  # no tenants left = memberships cleared: the caller denies (and old tokens die)
            user.default_tenant_id = sorted(tenants)[0]
    elif not memberships_of(db, user.id, active_only=True):
        raise OidcError("no_memberships")
    user.last_login_at = now
    db.flush()
    return user
