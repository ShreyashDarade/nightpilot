"""Sign in to a running TriagePilot stack the way the console does: OpenID Connect authorization code + PKCE (S256) against the stack's Keycloak.

    from keycloak_login import sign_in
    session = sign_in("https://triagepilot.localhost:8443", "<user in the realm>", password, verify="deploy/prod/certs/caddy-root.crt")
    headers = session.headers          # {"Authorization": "Bearer ..."}  (the API session, not the IdP token)

It is a headless browser-equivalent, not a shortcut: the API's ``/v1/auth/oidc/config`` says which issuer, client and redirect URI to use, the
IdP's own login form is submitted, the code is exchanged at ``/v1/auth/oidc/callback`` (the API verifies the ID token), and the role and tenant
come from the IdP groups, exactly as for a person. Local password login is never used.

The user must exist in the Keycloak realm; this module creates no accounts. Passwords are passed in by the caller (from a file or the
environment) and are never printed or stored.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

SCOPES_DEFAULT = "openid profile email"


class SignInError(RuntimeError):
    """Sign-in failed; the message names the step, never a credential or token."""


@dataclass(frozen=True)
class Session:
    token: str
    user: dict
    tenants: list[dict]

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def _authorize(api: httpx.Client, idp: httpx.Client, base: str, email: str, password: str, *, force_login: bool) -> tuple[str, str, str, dict]:
    """The browser part: authorization request with PKCE, the IdP's login form, the redirect carrying the code. Returns (code, verifier, nonce, oidc config).
    ``force_login`` adds ``prompt=login&max_age=0`` so the IdP re-authenticates the user (what a re-authentication needs)."""
    cfg = api.get(f"{base}/v1/auth/oidc/config")
    if cfg.status_code != 200:
        raise SignInError(f"oidc config: HTTP {cfg.status_code}")
    c = (cfg.json().get("data") or {})
    if not c.get("enabled") or not c.get("authorization_endpoint") or not c.get("redirect_uri"):
        raise SignInError("the API reports OIDC sign-in is not configured (or the IdP is unreachable)")
    verifier, challenge = _pkce()
    nonce = secrets.token_urlsafe(16)
    q = {"client_id": c["client_id"], "response_type": "code", "scope": c.get("scopes") or SCOPES_DEFAULT, "redirect_uri": c["redirect_uri"],
         "state": secrets.token_urlsafe(8), "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
    if force_login:
        q |= {"prompt": "login", "max_age": "0"}
    r = idp.get(f"{c['authorization_endpoint']}?{urlencode(q)}")
    form = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', r.text)
    if not form:
        raise SignInError(f"IdP did not show a login form (HTTP {r.status_code})")
    r2 = idp.post(html.unescape(form.group(1)), data={"username": email, "password": password, "credentialId": ""})
    loc = r2.headers.get("location", "")
    code = parse_qs(urlparse(loc).query).get("code", [None])[0] if r2.status_code in (302, 303) and loc.startswith(c["redirect_uri"]) else None
    if not code:
        raise SignInError(f"IdP refused the login (HTTP {r2.status_code})")
    return code, verifier, nonce, c


def _error_code(r: httpx.Response) -> str:
    return ((r.json().get("error") or {}).get("code") if r.headers.get("content-type", "").startswith("application/json") else None) or "?"


def sign_in(base_url: str, email: str, password: str, *, verify: bool | str = True, timeout: float = 30.0) -> Session:
    """OIDC code + PKCE sign-in; returns the API session. ``verify`` is True, False, or a CA bundle path (e.g. the stack's local CA root)."""
    base = base_url.rstrip("/")
    with httpx.Client(timeout=timeout, verify=verify) as api, httpx.Client(timeout=timeout, verify=verify, follow_redirects=False) as idp:
        code, verifier, nonce, c = _authorize(api, idp, base, email, password, force_login=False)
        cb = api.post(f"{base}/v1/auth/oidc/callback", json={"code": code, "code_verifier": verifier, "redirect_uri": c["redirect_uri"], "nonce": nonce})
        if cb.status_code != 200:
            raise SignInError(f"API refused the OIDC code (HTTP {cb.status_code}, {_error_code(cb)})")
        d = cb.json()["data"]
        return Session(token=d["token"], user=d["user"], tenants=d["tenants"])


def reauth(base_url: str, session: Session, email: str, password: str, *, verify: bool | str = True, timeout: float = 30.0) -> dict[str, str]:
    """Re-authenticate at the IdP (prompt=login, max_age=0) and exchange the code at /v1/auth/oidc/reauth. Returns the headers a sensitive call needs:
    the session bearer plus X-Reauth-Token (valid a few minutes)."""
    base = base_url.rstrip("/")
    with httpx.Client(timeout=timeout, verify=verify) as api, httpx.Client(timeout=timeout, verify=verify, follow_redirects=False) as idp:
        code, verifier, nonce, c = _authorize(api, idp, base, email, password, force_login=True)
        r = api.post(f"{base}/v1/auth/oidc/reauth", headers=session.headers,
                     json={"code": code, "code_verifier": verifier, "redirect_uri": c["redirect_uri"], "nonce": nonce})
        if r.status_code != 200:
            raise SignInError(f"API refused the re-authentication (HTTP {r.status_code}, {_error_code(r)})")
        return {**session.headers, "X-Reauth-Token": r.json()["data"]["reauth_token"]}
