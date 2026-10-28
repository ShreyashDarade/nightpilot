"""Short-lived re-authentication tokens (password re-entry) for sensitive operations (spec 11: approvals, kill switch)."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

import jwt

REAUTH_TTL_S = 300
_TYP = "triagepilot-reauth"


class ReauthError(Exception):
    pass


@dataclass(frozen=True)
class ReauthClaims:
    user_id: str
    tenant_id: str
    exp: int


def issue_reauth_token(*, secret: str, user_id: str, tenant_id: str, ttl_s: int = REAUTH_TTL_S) -> tuple[str, int]:
    exp = int(time.time()) + ttl_s
    tok = jwt.encode(
        {"typ": _TYP, "aud": "reauth", "sub": user_id, "tid": tenant_id, "exp": exp, "jti": uuid.uuid4().hex},
        secret, algorithm="HS256",
    )
    return tok, exp


def decode_reauth_token(token: str, *, secret: str) -> ReauthClaims:
    try:
        d = jwt.decode(token, secret, algorithms=["HS256"], audience="reauth", options={"require": ["exp", "sub", "tid", "typ", "aud"]})
    except jwt.PyJWTError as exc:
        raise ReauthError(type(exc).__name__) from exc
    if d.get("typ") != _TYP:
        raise ReauthError("wrong token type")
    return ReauthClaims(user_id=d["sub"], tenant_id=d["tid"], exp=int(d["exp"]))
