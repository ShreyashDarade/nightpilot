"""Per-run scoped credentials for investigation workers (docs/design/AGENTIC_THREATS.md, Phase 1).

A run token is bound to exactly one tenant and one run, carries read-only evidence scopes and expires at
the run deadline. It is signed with a key that is distinct from the user-session key and carries a
``typ`` claim, so a user token is never accepted as a run token or the other way round. Workers hold
no other credential: no DB access, no admin or user tokens.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import jwt

RUN_TOKEN_TYP = "triagepilot-run"
RUN_AUDIENCE = "evidence-tools"
READ_SCOPES = ("evidence:read",)  # the only scope that exists; there is intentionally no write scope


class RunTokenError(Exception):
    """Invalid, expired or wrongly scoped run token (message is safe to log, not to return)."""


@dataclass(frozen=True)
class RunClaims:
    run_id: str
    tenant_id: str
    alert_id: str
    scopes: tuple[str, ...]
    exp: int


def issue_run_token(*, secret: str, run_id: str, tenant_id: str, alert_id: str, deadline_s: int, now: float | None = None) -> str:
    issued = int(now if now is not None else time.time())
    return jwt.encode(
        {
            "typ": RUN_TOKEN_TYP, "aud": RUN_AUDIENCE, "sub": f"run:{run_id}", "run": run_id, "tid": tenant_id,
            "aid": alert_id, "scp": list(READ_SCOPES), "iat": issued, "exp": issued + max(1, int(deadline_s)),
        },
        secret,
        algorithm="HS256",
    )


def decode_run_token(token: str, *, secret: str, required_scope: str = "evidence:read") -> RunClaims:
    try:
        data = jwt.decode(
            token, secret, algorithms=["HS256"], audience=RUN_AUDIENCE,
            options={"require": ["exp", "aud", "run", "tid", "aid", "scp", "typ"]},
        )
    except jwt.PyJWTError as exc:
        raise RunTokenError(type(exc).__name__) from exc
    if data.get("typ") != RUN_TOKEN_TYP:
        raise RunTokenError("wrong token type")
    scopes = tuple(data.get("scp", ()))
    if required_scope not in scopes:
        raise RunTokenError("missing scope")
    return RunClaims(run_id=data["run"], tenant_id=data["tid"], alert_id=data["aid"], scopes=scopes, exp=int(data["exp"]))
