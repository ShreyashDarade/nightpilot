"""Server-side login sessions with a rotating refresh token (httpOnly cookie) behind short-lived access JWTs.

* The access token (15 minutes in prod) carries ``sid``; every request checks the session is still active, so logout and an admin's
  "revoke sessions" take effect immediately instead of at token expiry.
* The refresh token is a random secret shown to the browser once per rotation. Only its SHA-256 is stored. Each refresh rotates it. Replaying
  a token that was already rotated (outside a 10 second grace for two tabs racing) means it leaked: the whole session is revoked.
* The session has an absolute lifetime and an idle timeout.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.telemetry import new_id
from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.db.models import AuthSessionRow
from triagepilot_schemas import SessionInfo


def utcnow() -> datetime:
    """WALL-clock time: session lifetimes must not follow the simulated clock the demo-history seeder uses (JWT expiry is wall-clock too)."""
    from datetime import UTC

    return datetime.now(UTC)


COOKIE_NAME = "tp_refresh"
GRACE_S = 10
USER_AGENT_MAX = 256
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class SessionError(Exception):
    """The refresh cookie/session cannot be used. ``reason`` is machine readable; the message is safe to log."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _aware(d: datetime) -> datetime:
    from datetime import UTC

    return d if d.tzinfo else d.replace(tzinfo=UTC)


def new_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def cookie_value(session_id: str, token: str) -> str:
    return f"{session_id}.{token}"


def parse_cookie(value: str | None) -> tuple[str, str] | None:
    if not value or "." not in value or len(value) > 200:
        return None
    sid, _, token = value.partition(".")
    return (sid, token) if sid.startswith("ses_") and token else None


def clean_user_agent(value: str | None) -> str | None:
    """The User-Agent as shown in the session list: control characters removed, surrounding blanks trimmed, at most 256 characters; None when nothing is left."""
    if not value:
        return None
    cleaned = _CONTROL.sub("", value).strip()[:USER_AGENT_MAX]
    return cleaned or None


def create(db: Session, *, user_id: str, tenant_id: str, method: str, auth_time: datetime | None, ip: str | None,
           user_agent: str | None = None, settings: Settings | None = None) -> tuple[AuthSessionRow, str]:
    s = settings or get_settings()
    now = utcnow()
    token = new_refresh_token()
    row = AuthSessionRow(
        id=new_id("ses"), user_id=user_id, tenant_id=tenant_id, method=method, refresh_hash=_hash(token), auth_time=auth_time or now,
        created_at=now, last_used_at=now, expires_at=now + timedelta(seconds=s.refresh_ttl_s), ip=ip, user_agent=clean_user_agent(user_agent),
    )
    db.add(row)
    db.flush()
    return row, token


def is_active(row: AuthSessionRow | None, settings: Settings | None = None) -> bool:
    if row is None or row.revoked_at is not None:
        return False
    s = settings or get_settings()
    now = utcnow()
    return _aware(row.expires_at) > now and now - _aware(row.last_used_at) <= timedelta(seconds=s.refresh_idle_s)


def live_clauses(now: datetime | None = None, settings: Settings | None = None) -> list:
    """The SQL form of is_active(): not revoked, not expired, not idle longer than refresh_idle_s."""
    s = settings or get_settings()
    now = now or utcnow()
    return [AuthSessionRow.revoked_at.is_(None), AuthSessionRow.expires_at > now, AuthSessionRow.last_used_at >= now - timedelta(seconds=s.refresh_idle_s)]


def live_for_user(db: Session, user_id: str, *, tenant_id: str | None = None, limit: int | None = 50, settings: Settings | None = None) -> list[AuthSessionRow]:
    """A user's LIVE sessions, most recently used first. ``tenant_id`` keeps only the sessions whose active tenant is that one."""
    s = settings or get_settings()
    stmt = select(AuthSessionRow).where(AuthSessionRow.user_id == user_id, *live_clauses(settings=s))
    if tenant_id is not None:
        stmt = stmt.where(AuthSessionRow.tenant_id == tenant_id)
    stmt = stmt.order_by(AuthSessionRow.last_used_at.desc(), AuthSessionRow.id)
    if limit is not None:
        stmt = stmt.limit(limit)
    return [r for r in db.execute(stmt).scalars() if is_active(r, s)]


def info(row: AuthSessionRow, *, current_id: str | None = None) -> SessionInfo:
    """The API view of a session: no token, hash or refresh material exists in it."""
    return SessionInfo(id=row.id, created_at=_aware(row.created_at), last_seen_at=_aware(row.last_used_at), expires_at=_aware(row.expires_at), method=row.method,  # type: ignore[arg-type]
                       ip=row.ip, user_agent=row.user_agent, current=bool(current_id) and row.id == current_id)


def rotate(db: Session, cookie: str | None, settings: Settings | None = None) -> tuple[AuthSessionRow, str | None]:
    """Validate the refresh cookie and rotate it. Returns (session, new_token); new_token is None inside the grace window (the other
    tab already holds the fresh cookie). Raises SessionError; ``refresh_reuse`` means the session was revoked (caller persists that)."""
    parsed = parse_cookie(cookie)
    if parsed is None:
        raise SessionError("no_cookie")
    sid, token = parsed
    row = db.execute(select(AuthSessionRow).where(AuthSessionRow.id == sid).with_for_update()).scalar_one_or_none()
    if row is None:
        raise SessionError("unknown_session")
    if row.revoked_at is not None:
        raise SessionError("revoked")
    s = settings or get_settings()
    if not is_active(row, s):
        raise SessionError("expired")
    h = _hash(token)
    now = utcnow()
    if hmac.compare_digest(h, row.refresh_hash):
        new = new_refresh_token()
        row.prev_refresh_hash, row.refresh_hash, row.rotated_at, row.last_used_at = row.refresh_hash, _hash(new), now, now
        return row, new
    if row.prev_refresh_hash and hmac.compare_digest(h, row.prev_refresh_hash):
        if row.rotated_at is not None and (now - _aware(row.rotated_at)).total_seconds() <= GRACE_S:
            row.last_used_at = now
            return row, None  # two tabs racing on the same cookie: honour it, but do not rotate again
        raise SessionError("refresh_reuse")
    raise SessionError("bad_token")


def revoke(db: Session, session_id: str, reason: str) -> bool:
    row = db.get(AuthSessionRow, session_id)
    if row is None or row.revoked_at is not None:
        return False
    row.revoked_at, row.revoked_reason = utcnow(), reason
    return True


def revoke_user(db: Session, user_id: str, reason: str, *, except_session: str | None = None) -> int:
    n = 0
    for row in db.execute(select(AuthSessionRow).where(AuthSessionRow.user_id == user_id, AuthSessionRow.revoked_at.is_(None))).scalars():
        if row.id != except_session:
            row.revoked_at, row.revoked_reason = utcnow(), reason
            n += 1
    return n


def cookie_attrs(settings: Settings | None = None) -> dict[str, object]:
    s = settings or get_settings()
    secure = s.env == "prod" or bool(s.public_url and s.public_url.startswith("https://"))
    return {"key": COOKIE_NAME, "httponly": True, "secure": secure, "samesite": "strict", "path": "/v1/auth", "max_age": s.refresh_ttl_s}
