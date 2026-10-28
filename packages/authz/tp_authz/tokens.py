"""Dev JWT (HS256) with ``sub``/``tid``/``role`` claims. Production swaps this for OIDC."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

import jwt


class TokenError(Exception):
    """Token missing, malformed, expired or wrongly signed. Message is safe to log, not to return."""


@dataclass(frozen=True)
class TokenClaims:
    sub: str
    tid: str
    role: str
    exp: int
    jti: str


def issue_token(*, secret: str, user_id: str, tenant_id: str, role: str, ttl_s: int = 8 * 3600) -> str:
    now = int(time.time())
    return jwt.encode(
        {"sub": user_id, "tid": tenant_id, "role": role, "iat": now, "exp": now + ttl_s, "jti": uuid.uuid4().hex},
        secret,
        algorithm="HS256",
    )


def decode_token(token: str, *, secret: str) -> TokenClaims:
    try:
        data = jwt.decode(token, secret, algorithms=["HS256"], options={"require": ["sub", "tid", "role", "exp"]})
    except jwt.PyJWTError as exc:
        raise TokenError(type(exc).__name__) from exc
    return TokenClaims(
        sub=data["sub"], tid=data["tid"], role=data["role"], exp=int(data["exp"]), jti=data.get("jti", "")
    )
