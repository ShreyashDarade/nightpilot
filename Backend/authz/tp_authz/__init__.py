"""Dev JWT auth and the RBAC permission matrix (FR-001, FR-014)."""

from .passwords import hash_password, verify_password
from .rbac import NON_HUMAN_ROLES, PERMISSIONS_BY_ROLE, Permission, has_permission, permissions_for
from .reauth import REAUTH_TTL_S, ReauthClaims, ReauthError, decode_reauth_token, issue_reauth_token
from .run_tokens import RunClaims, RunTokenError, decode_run_token, issue_run_token
from .tokens import TokenClaims, TokenError, decode_token, issue_token

__all__ = [
    "REAUTH_TTL_S",
    "ReauthClaims",
    "ReauthError",
    "decode_reauth_token",
    "issue_reauth_token",
    "RunClaims",
    "RunTokenError",
    "decode_run_token",
    "issue_run_token",
    "NON_HUMAN_ROLES",
    "PERMISSIONS_BY_ROLE",
    "Permission",
    "TokenClaims",
    "TokenError",
    "decode_token",
    "has_permission",
    "hash_password",
    "issue_token",
    "permissions_for",
    "verify_password",
]
