"""The caller's own login sessions: list them, sign one out, sign all the others out.

* ``GET    /v1/me/sessions``             live sessions of the signed-in user, newest first (at most 50). ``current`` marks the session behind this access token.
* ``DELETE /v1/me/sessions/{session_id}`` end one of the caller's own sessions (204). Unknown, someone else's and already ended are all the same 404. Ending the CURRENT
                                          session signs the caller out (the refresh cookie is cleared in the same response).
* ``POST   /v1/me/sessions/revoke-all``  end every session of the caller, or every one but this one (``keep_current``, default true).

No role permission: it is the caller's own data (every role, auditor and customer_viewer included). No Idempotency-Key and no re-authentication: ending a session is idempotent and
only ever REDUCES access. Responses never carry the refresh token, its hash or any other credential material (the model has no such field). The admin view of another user's
sessions is ``GET /v1/admin/users/{user_id}/sessions`` (routes/auth/users.py).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, ConfigDict, StrictBool
from sqlalchemy import select
from triagepilot_schemas import SessionInfo

from triagepilot_api.auth import sessions
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import not_found
from triagepilot_api.db.models import AuthSessionRow
from triagepilot_api.routes.auth.login import _clear_refresh_cookie
from triagepilot_api.routes.helpers import ok

router = APIRouter(route_class=UnitOfWorkRoute, tags=["auth"])

REASON_ONE = "user_revoked"
REASON_ALL = "user_revoked_all"


class RevokeAllSessions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    keep_current: StrictBool = True


class SessionsRevoked(BaseModel):
    revoked: int


@router.get("/me/sessions", response_model=Envelope[list[SessionInfo]])
def list_my_sessions(ctx: RequestContext = Depends(current)):
    rows = sessions.live_for_user(ctx.db, ctx.user_id)
    return ok(ctx, [sessions.info(r, current_id=ctx.session_id) for r in rows])


@router.delete("/me/sessions/{session_id}", status_code=204, response_class=Response)
def revoke_my_session(session_id: str, ctx: RequestContext = Depends(current)):
    row = ctx.db.execute(select(AuthSessionRow).where(AuthSessionRow.id == session_id, AuthSessionRow.user_id == ctx.user_id).with_for_update()).scalar_one_or_none()
    is_current = row is not None and row.id == ctx.session_id
    # only what GET /me/sessions lists can be addressed (plus the caller's own current session, whatever its idle state): everything else is the same 404
    if row is None or row.revoked_at is not None or not (is_current or sessions.is_active(row)):
        raise not_found("session")
    sessions.revoke(ctx.db, row.id, REASON_ONE)
    ctx.audit("me.session.revoke", f"session:{row.id}", {"current": is_current, "method": row.method})
    out = Response(status_code=204)
    if is_current:
        _clear_refresh_cookie(out)  # the caller just signed themself out: drop the cookie too
    return out


@router.post("/me/sessions/revoke-all", response_model=Envelope[SessionsRevoked])
def revoke_all_my_sessions(body: RevokeAllSessions, response: Response, ctx: RequestContext = Depends(current)):
    keep = ctx.session_id if body.keep_current else None
    live = {r.id for r in sessions.live_for_user(ctx.db, ctx.user_id, limit=None)}
    sessions.revoke_user(ctx.db, ctx.user_id, REASON_ALL, except_session=keep)  # also ends the dead (idle/expired) rows still marked open; the count is what the caller could see
    n = len(live - {keep})
    ctx.audit("me.session.revoke_all", f"user:{ctx.user_id}", {"revoked": n, "keep_current": body.keep_current})
    if keep is None:
        _clear_refresh_cookie(response)
    return ok(ctx, SessionsRevoked(revoked=n))
