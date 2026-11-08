"""User administration for ONE tenant: the single implementation behind ``/v1/admin/users`` and SCIM, so both enforce the same rules.

* A user row is global (identity); the role and the enabled/disabled state live on the tenant MEMBERSHIP, so an admin of tenant A can never
  change what a shared user may do in tenant B. A user is reported ``disabled`` if either the identity or this tenant's membership is.
* Guards: nobody can demote, disable or remove themselves, and the last active admin of a tenant can never be demoted, disabled or removed.
* Every change ends the affected sessions of THAT tenant, so a demotion or disablement bites immediately (the role is also re-read from
  the database on every request).
* Roles an identity provider manages (``source`` oidc/scim) cannot be edited by hand: the next login/SCIM push would silently undo it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from triagepilot.authz import NON_HUMAN_ROLES, PERMISSIONS_BY_ROLE, hash_password
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth import sessions
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import AuthSessionRow, MembershipRow, UserRow

ROLES: tuple[str, ...] = tuple(PERMISSIONS_BY_ROLE)
SCIM_ROLES: tuple[str, ...] = tuple(r for r in ROLES if r != "customer_viewer" and r not in NON_HUMAN_ROLES)  # the customer portal role and the service account are granted by an administrator, never by an IdP group
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$")
MIN_PASSWORD = 12


@dataclass
class Subject:
    """Who is doing it (for the guards and the audit trail)."""

    user_id: str  # '' for SCIM (a token, not a person)
    label: str  # audit actor


def normalize_email(email: str) -> str:
    e = (email or "").strip().lower()
    if not _EMAIL.match(e):
        raise ApiError("VALIDATION_ERROR", "a valid e-mail address is required")
    return e


def check_role(role: str) -> str:
    if role not in ROLES:
        raise ApiError("VALIDATION_ERROR", f"role must be one of: {', '.join(ROLES)}")
    return role


def view(user: UserRow, m: MembershipRow) -> dict[str, Any]:
    return {
        "id": user.id, "email": user.email, "display_name": user.display_name, "role": m.role,
        "status": "active" if user.status == "active" and m.status == "active" else "disabled",
        "source": user.source, "last_login_at": user.last_login_at, "created_at": user.created_at, "service_account": m.role in NON_HUMAN_ROLES,
    }


def get(db: Session, tenant_id: str, user_id: str, *, for_update: bool = False) -> tuple[UserRow, MembershipRow]:
    """Missing and other-tenant users are indistinguishable."""
    stmt = select(MembershipRow).where(MembershipRow.tenant_id == tenant_id, MembershipRow.user_id == user_id)
    m = db.execute(stmt.with_for_update() if for_update else stmt).scalar_one_or_none()
    user = db.get(UserRow, user_id) if m is not None else None
    if m is None or user is None:
        raise not_found("user")
    return user, m


def by_email(db: Session, tenant_id: str, email: str) -> tuple[UserRow, MembershipRow] | None:
    row = db.execute(select(UserRow, MembershipRow).join(MembershipRow, MembershipRow.user_id == UserRow.id)
                     .where(MembershipRow.tenant_id == tenant_id, UserRow.email == email.strip().lower())).first()
    return (row.UserRow, row.MembershipRow) if row else None


def listing(db: Session, tenant_id: str, *, q: str | None = None, role: str | None = None, status: str | None = None,
            offset: int = 0, limit: int = 50) -> list[tuple[UserRow, MembershipRow]]:
    stmt = (select(UserRow, MembershipRow).join(MembershipRow, MembershipRow.user_id == UserRow.id)
            .where(MembershipRow.tenant_id == tenant_id).order_by(UserRow.email).offset(offset).limit(limit + 1))
    if q:
        like = f"%{q.strip().lower().replace('%', '').replace('_', '')}%"
        stmt = stmt.where(or_(func.lower(UserRow.email).like(like), func.lower(UserRow.display_name).like(like)))
    if role:
        stmt = stmt.where(MembershipRow.role == check_role(role))
    if status == "active":
        stmt = stmt.where(UserRow.status == "active", MembershipRow.status == "active")
    elif status == "disabled":
        stmt = stmt.where(or_(UserRow.status != "active", MembershipRow.status != "active"))
    elif status:
        raise ApiError("VALIDATION_ERROR", "status must be active or disabled")
    return [(r.UserRow, r.MembershipRow) for r in db.execute(stmt).all()]


def _other_active_admins(db: Session, tenant_id: str, excluding_user_id: str) -> int:
    return db.execute(
        select(func.count()).select_from(MembershipRow).join(UserRow, UserRow.id == MembershipRow.user_id)
        .where(MembershipRow.tenant_id == tenant_id, MembershipRow.role == "admin", MembershipRow.status == "active",
               UserRow.status == "active", MembershipRow.user_id != excluding_user_id)
    ).scalar_one()


def _guard(db: Session, tenant_id: str, who: Subject, user: UserRow, m: MembershipRow, *, what: str) -> None:
    """``what``: demote | disable | remove. Raises 409 CONFLICT with a reason code in details."""
    if who.user_id and who.user_id == user.id:
        raise ApiError("CONFLICT", f"You cannot {what} your own account", [{"reason": "SELF_CHANGE"}])
    if m.role == "admin" and m.status == "active" and user.status == "active" and _other_active_admins(db, tenant_id, user.id) == 0:
        raise ApiError("CONFLICT", f"The last administrator cannot be {what}d" if what != "remove" else "The last administrator cannot be removed",
                       [{"reason": "LAST_ADMIN"}])


def _end_tenant_sessions(db: Session, user_id: str, tenant_id: str, reason: str) -> int:
    n = 0
    for row in db.execute(select(AuthSessionRow).where(AuthSessionRow.user_id == user_id, AuthSessionRow.tenant_id == tenant_id,
                                                         AuthSessionRow.revoked_at.is_(None))).scalars():
        row.revoked_at, row.revoked_reason = utcnow(), reason
        n += 1
    return n


def create(db: Session, tenant_id: str, *, email: str, display_name: str, role: str, password: str | None = None,
           source: str = "local", external_id: str | None = None, active: bool = True) -> tuple[UserRow, MembershipRow]:
    email = normalize_email(email)
    check_role(role)
    if db.execute(select(UserRow.id).where(UserRow.email == email)).first():
        # one message whether the e-mail exists here or in another tenant: an admin must not be able to probe who else is registered
        raise ApiError("CONFLICT", "A user with that e-mail already exists", [{"reason": "EMAIL_EXISTS"}])
    if password is not None and len(password) < MIN_PASSWORD:
        raise ApiError("VALIDATION_ERROR", f"password must be at least {MIN_PASSWORD} characters")
    if role in NON_HUMAN_ROLES and (password is None or source != "local"):
        raise ApiError("VALIDATION_ERROR", "a service account signs in with a local password: send `password` (at least 12 characters); an identity provider cannot create one")
    user = UserRow(id=new_id("usr"), email=email, display_name=(display_name or email).strip()[:200], default_tenant_id=tenant_id,
                   password_hash=hash_password(password) if password else "!", status="active", source=source, created_at=utcnow())
    db.add(user)
    db.flush()
    m = MembershipRow(user_id=user.id, tenant_id=tenant_id, role=role, status="active" if active else "disabled", scim_external_id=external_id)
    db.add(m)
    db.flush()
    return user, m


def set_role(db: Session, tenant_id: str, who: Subject, user: UserRow, m: MembershipRow, role: str, *, from_idp: bool = False) -> bool:
    """Returns whether anything changed."""
    check_role(role)
    if role == m.role:
        return False
    if role in NON_HUMAN_ROLES and (from_idp or user.source != "local" or user.password_hash in ("", "!")):
        raise ApiError("VALIDATION_ERROR", "only a local user with a password can become a service account", [{"reason": "NO_LOCAL_PASSWORD"}])
    if not from_idp and user.source in ("oidc", "scim"):
        raise ApiError("CONFLICT", f"This user's role is managed by the identity provider ({user.source}); change their group there",
                       [{"reason": "IDP_MANAGED"}])
    if m.role == "admin":
        _guard(db, tenant_id, who, user, m, what="demote")
    m.role = role
    _end_tenant_sessions(db, user.id, tenant_id, "role_changed")  # the next sign-in/refresh issues a token for the new role
    db.flush()
    return True


def set_status(db: Session, tenant_id: str, who: Subject, user: UserRow, m: MembershipRow, status: str) -> bool:
    if status not in ("active", "disabled"):
        raise ApiError("VALIDATION_ERROR", "status must be active or disabled")
    if status == m.status:
        return False
    if status == "disabled":
        _guard(db, tenant_id, who, user, m, what="disable")
    m.status = status
    if status == "disabled":
        _end_tenant_sessions(db, user.id, tenant_id, "user_disabled")
    db.flush()
    return True


def remove(db: Session, tenant_id: str, who: Subject, user: UserRow, m: MembershipRow) -> None:
    """Take the user out of THIS tenant (the identity stays; a user with no tenant left cannot sign in anywhere)."""
    _guard(db, tenant_id, who, user, m, what="remove")
    _end_tenant_sessions(db, user.id, tenant_id, "removed")
    db.delete(m)
    db.flush()
    if not db.execute(select(MembershipRow.id).where(MembershipRow.user_id == user.id)).first():
        user.status = "disabled"
        sessions.revoke_user(db, user.id, "removed")
    elif user.default_tenant_id == tenant_id:
        user.default_tenant_id = db.execute(select(MembershipRow.tenant_id).where(MembershipRow.user_id == user.id).order_by(MembershipRow.tenant_id)).scalars().first()
    db.flush()


def revoke_sessions(db: Session, tenant_id: str, user: UserRow) -> int:
    """Sign the user out of THIS tenant (sessions whose active tenant is this one)."""
    return _end_tenant_sessions(db, user.id, tenant_id, "admin_revoked")
