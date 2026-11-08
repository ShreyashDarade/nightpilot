"""OpenID Connect relying party: authorization code + PKCE, the IdP subject linked to a user, groups mapped to role/tenant.

Flow (the console runs PKCE; the API completes it):
  1. console -> IdP authorize (code_challenge, state, nonce, scope; ``prompt=login&max_age=0`` for re-authentication)
  2. IdP -> console redirect_uri?code=...
  3. console -> ``POST /v1/auth/oidc/callback {code, code_verifier, redirect_uri, nonce}``
  4. API -> IdP token endpoint (code + code_verifier [+ client secret]); the ID token is verified: signature against the IdP's JWKS,
     issuer, audience (+azp), expiry, nonce; algorithms are pinned to asymmetric ones (never ``none``/HS*).
  5. ``sub`` (+issuer) identifies the user; groups are mapped through ``TP_OIDC_ROLE_MAP`` to tenant memberships and a role.

Nothing from the IdP is trusted beyond a verified ID token. Codes, verifiers and tokens are never logged or stored.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx
import jwt

from triagepilot.authz import NON_HUMAN_ROLES, PERMISSIONS_BY_ROLE
from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.core.errors import ApiError

log = logging.getLogger("triagepilot.oidc")

ALLOWED_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384")
LEEWAY_S = 60
_ROLE_RANK = {"customer_viewer": 0, "auditor": 1, "analyst_l1": 2, "responder_l2": 3, "soc_manager": 4, "admin": 5}
_TTL_S = 600


class OidcError(ApiError):
    """A sign-in failure. Always surfaces as AUTHENTICATION_REQUIRED with a generic message (the detail goes to the log/audit only)."""

    def __init__(self, reason: str):
        super().__init__("AUTHENTICATION_REQUIRED", "Sign-in with your identity provider failed")
        self.reason = reason


# ------------------------------------------------------------------ http (one seam for tests and the outbound-URL guard)

_client_factory: Any = None


def set_client_factory(factory: Any) -> None:  # noqa: ANN401 - tests inject a transport; the SSRF guard wraps it
    global _client_factory
    _client_factory = factory
    reset_cache()


def http() -> httpx.Client:
    if _client_factory is not None:
        return _client_factory()
    from triagepilot_api.core.net_guard import guarded_client

    return guarded_client(timeout=10.0)  # the issuer is configuration, but its metadata is network data: never reach internal addresses


# ------------------------------------------------------------------ discovery + JWKS (cached)

_lock = threading.Lock()
_meta: tuple[float, dict[str, Any]] | None = None
_jwks: tuple[float, dict[str, Any]] | None = None


def reset_cache() -> None:
    global _meta, _jwks
    with _lock:
        _meta, _jwks = None, None


def enabled(s: Settings | None = None) -> bool:
    s = s or get_settings()
    return bool(s.oidc_issuer and s.oidc_client_id and s.oidc_redirect_uri)


def _same_origin(url: str, issuer: str) -> bool:
    a, b = urlparse(url), urlparse(issuer)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def metadata(s: Settings | None = None, *, force: bool = False) -> dict[str, Any]:
    s = s or get_settings()
    global _meta
    with _lock:
        if _meta and not force and _meta[0] > time.monotonic():
            return _meta[1]
    issuer = (s.oidc_issuer or "").rstrip("/")
    try:
        with http() as c:
            r = c.get(f"{issuer}/.well-known/openid-configuration")
        r.raise_for_status()
        doc = r.json()
    except Exception as exc:  # noqa: BLE001
        raise OidcError(f"discovery_failed:{type(exc).__name__}") from None
    if doc.get("issuer", "").rstrip("/") != issuer:
        raise OidcError("issuer_mismatch")
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        # discovery is data from the network: its endpoints must live on the configured issuer's origin (no redirecting us to other hosts)
        if not doc.get(key) or not _same_origin(doc[key], issuer):
            raise OidcError(f"discovery_endpoint_off_origin:{key}")
    with _lock:
        _meta = (time.monotonic() + _TTL_S, doc)
    return doc


def _jwk_for(kid: str | None, alg: str, s: Settings) -> Any:  # noqa: ANN401
    global _jwks
    for attempt in (0, 1):  # a key the cache does not know may be a rotation: refetch once
        with _lock:
            cached = _jwks if (_jwks and _jwks[0] > time.monotonic() and attempt == 0) else None
        if cached is None:
            uri = metadata(s)["jwks_uri"]
            try:
                with http() as c:
                    r = c.get(uri)
                r.raise_for_status()
                data = r.json()
            except Exception as exc:  # noqa: BLE001
                raise OidcError(f"jwks_failed:{type(exc).__name__}") from None
            with _lock:
                _jwks = (time.monotonic() + _TTL_S, data)
            cached = _jwks
        keys = cached[1].get("keys", [])
        for k in keys:
            if (kid is None or k.get("kid") == kid) and k.get("kty") in ("RSA", "EC") and k.get("use", "sig") == "sig":
                try:
                    return jwt.PyJWK(k, algorithm=alg).key
                except Exception:  # noqa: BLE001
                    continue
    raise OidcError("unknown_signing_key")


# ------------------------------------------------------------------ token exchange + ID token verification


def exchange_code(code: str, verifier: str, redirect_uri: str, s: Settings | None = None) -> str:
    """Authorization-code (+PKCE) exchange at the IdP. Returns the raw ID token. The redirect URI must be the configured one."""
    s = s or get_settings()
    if redirect_uri != s.oidc_redirect_uri:
        raise OidcError("redirect_uri_mismatch")
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "client_id": s.oidc_client_id or "",
            "code_verifier": verifier}
    if s.oidc_client_secret:
        form["client_secret"] = s.oidc_client_secret
    try:
        with http() as c:
            r = c.post(metadata(s)["token_endpoint"], data=form, headers={"Accept": "application/json"})
    except OidcError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise OidcError(f"token_endpoint_unreachable:{type(exc).__name__}") from None
    if r.status_code != 200:
        raise OidcError(f"token_endpoint_{r.status_code}")
    try:
        id_token = r.json().get("id_token")
    except ValueError:
        raise OidcError("token_endpoint_not_json") from None
    if not isinstance(id_token, str) or not id_token:
        raise OidcError("no_id_token")
    return id_token


def verify_id_token(raw: str, *, nonce: str | None = None, max_auth_age_s: int | None = None, s: Settings | None = None) -> dict[str, Any]:
    s = s or get_settings()
    try:
        header = jwt.get_unverified_header(raw)
    except jwt.PyJWTError:
        raise OidcError("malformed_id_token") from None
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:  # never "none", never HS* (that would let anyone who knows the client id forge tokens)
        raise OidcError(f"alg_not_allowed:{str(alg)[:12]}")
    key = _jwk_for(header.get("kid"), alg, s)
    try:
        claims = jwt.decode(
            raw, key, algorithms=[alg], audience=s.oidc_client_id, issuer=(s.oidc_issuer or "").rstrip("/"), leeway=LEEWAY_S,
            options={"require": ["exp", "iat", "sub", "iss", "aud"]},
        )
    except jwt.PyJWTError as exc:
        raise OidcError(f"id_token_invalid:{type(exc).__name__}") from None
    aud = claims.get("aud")
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != s.oidc_client_id:
        raise OidcError("azp_mismatch")
    if nonce is not None and claims.get("nonce") != nonce:
        raise OidcError("nonce_mismatch")
    if max_auth_age_s is not None:
        at = claims.get("auth_time")
        if not isinstance(at, int | float) or time.time() - at > max_auth_age_s or at > time.time() + LEEWAY_S:
            raise OidcError("auth_time_not_fresh")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise OidcError("no_subject")
    return claims


# ------------------------------------------------------------------ groups -> role/tenant


@dataclass
class Access:
    tenants: dict[str, str] = field(default_factory=dict)  # tenant id -> role ("*" = every active tenant)
    platform: bool = False

    def empty(self) -> bool:
        return not self.tenants


def parse_role_map(raw: str | None) -> dict[str, list[dict[str, Any]]]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        raise OidcError("role_map_invalid_json") from None
    out: dict[str, list[dict[str, Any]]] = {}
    for group, entry in (data or {}).items():
        entries = entry if isinstance(entry, list) else [entry]
        for e in entries:
            if not isinstance(e, dict) or e.get("role") not in PERMISSIONS_BY_ROLE or e.get("role") in NON_HUMAN_ROLES or not isinstance(e.get("tenant"), str):
                raise OidcError(f"role_map_invalid_entry:{group[:40]}")
            out.setdefault(group, []).append(e)
    return out


def groups_of(claims: dict[str, Any], s: Settings | None = None) -> list[str]:
    raw = claims.get("groups")
    if isinstance(raw, str):
        raw = [raw]
    return [g.lstrip("/") for g in raw if isinstance(g, str)] if isinstance(raw, list) else []


def resolve_access(claims: dict[str, Any], s: Settings | None = None) -> Access:
    """The highest mapped role per tenant across the user's groups; unmapped groups grant nothing."""
    s = s or get_settings()
    mapping = parse_role_map(s.oidc_role_map)
    access = Access()
    for g in groups_of(claims, s):
        for e in mapping.get(g, []):
            tid, role = e["tenant"], e["role"]
            if _ROLE_RANK.get(role, -1) >= _ROLE_RANK.get(access.tenants.get(tid, ""), -1):
                access.tenants[tid] = role
            access.platform = access.platform or bool(e.get("platform"))
    return access


def to_datetime(ts: Any) -> datetime | None:  # noqa: ANN401
    return datetime.fromtimestamp(ts, UTC) if isinstance(ts, int | float) else None
