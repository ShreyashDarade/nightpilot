"""End-to-end OIDC check against the prod stack (Keycloak stand-in + API), run inside the stack's edge network:

    docker run --rm --network tp-prod_edge -e SSL_CERT_FILE=/ca/root.crt -v <caddy-root.crt>:/ca/root.crt:ro \
      -v <secrets/keycloak_test_user_password>:/run/pw:ro -v deploy/prod/keycloak/pkce_check.py:/check.py:ro \
      --entrypoint python tp-prod-api:local /check.py

1. discovery document of the realm, issuer equals the configured TP_OIDC_ISSUER
2. an authorization request WITHOUT a PKCE challenge is refused by the SPA client (S256 is mandatory)
3. browser-equivalent login (authorization code + PKCE S256) for each test user -> a code at the SPA redirect URI
4. the code with a WRONG verifier is refused by the API; the right one returns a TriagePilot session whose role and tenant
   come from the IdP group through TP_OIDC_ROLE_MAP
Prints PASS/FAIL lines (no tokens, no passwords). Exit 1 on any failure.
"""

from __future__ import annotations

import base64
import hashlib
import html
import os
import re
import secrets
import sys
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

BASE = os.environ.get("TP_PUBLIC_URL", "https://triagepilot.localhost:8443")
ISSUER = os.environ.get("TP_OIDC_ISSUER", f"{BASE}/idp/realms/triagepilot")
CLIENT = os.environ.get("TP_OIDC_CLIENT_ID", "triagepilot-spa")
REDIRECT = f"{BASE}/auth/callback"
PASSWORD = open("/run/pw", encoding="utf-8").read().strip()
USERS = [("oidc.manager@acme.test", "soc_manager", "tnt_acme"), ("oidc.l1@acme.test", "analyst_l1", "tnt_acme"),
         ("oidc.analyst@globex.test", "analyst_l1", "tnt_globex")]
fails = 0


def res(ok: bool, msg: str) -> None:
    global fails
    fails += 0 if ok else 1
    print(f"{'PASS' if ok else 'FAIL'}  {msg}")


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def login(c: httpx.Client, disco: dict, email: str, challenge: str | None) -> tuple[int, str | None]:
    q = {"client_id": CLIENT, "response_type": "code", "scope": os.environ.get("TP_OIDC_SCOPES", "openid profile email"), "redirect_uri": REDIRECT,
         "state": secrets.token_urlsafe(8), "nonce": secrets.token_urlsafe(8)}
    if challenge:
        q |= {"code_challenge": challenge, "code_challenge_method": "S256"}
    r = c.get(f"{disco['authorization_endpoint']}?{urlencode(q)}")
    form = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', r.text)
    if not form:
        loc = r.headers.get("location", "")
        qs = parse_qs(urlparse(loc).query)
        if loc.startswith(REDIRECT) and "code" in qs:   # an existing SSO session: the IdP answers with a code directly
            return r.status_code, qs["code"][0]
        return r.status_code, ("error=" + qs.get("error", ["?"])[0] + ":" + qs.get("error_description", [""])[0]) if loc else None
    r2 = c.post(html.unescape(form.group(1)), data={"username": email, "password": PASSWORD, "credentialId": ""})
    loc = r2.headers.get("location", "")
    if r2.status_code in (302, 303) and loc.startswith(REDIRECT):
        return r2.status_code, parse_qs(urlparse(loc).query).get("code", [None])[0]
    return r2.status_code, None


def main() -> int:
    with httpx.Client(timeout=20, follow_redirects=False) as c:
        disco = c.get(f"{ISSUER}/.well-known/openid-configuration").json()
        res(disco.get("issuer") == ISSUER, f"discovery: issuer {disco.get('issuer')}")
        res("S256" in disco.get("code_challenge_methods_supported", []), "IdP supports PKCE S256")

        status, err = login(httpx.Client(timeout=20, follow_redirects=False), disco, USERS[0][0], challenge=None)
        res(str(err).startswith("error=invalid_request") and "code_challenge" in str(err).lower(),
            f"authorization request without PKCE is refused ({status} {err})")

        for email, role, tenant in USERS:
            jar = httpx.Client(timeout=20, follow_redirects=False)
            verifier, challenge = pkce()
            status, code = login(jar, disco, email, challenge)
            res(bool(code), f"{email}: IdP login with PKCE returned an authorization code (HTTP {status})")
            if not code:
                continue
            bad = c.post(f"{BASE}/v1/auth/oidc/callback", json={"code": code, "code_verifier": pkce()[0], "redirect_uri": REDIRECT})
            res(bad.status_code in (400, 401, 403), f"{email}: wrong code_verifier refused by the API (HTTP {bad.status_code})")
            # codes are single-use: get a fresh one for the real exchange
            verifier, challenge = pkce()
            status, code = login(jar, disco, email, challenge)
            ok = c.post(f"{BASE}/v1/auth/oidc/callback", json={"code": code, "code_verifier": verifier, "redirect_uri": REDIRECT})
            body = ok.json() if ok.headers.get("content-type", "").startswith("application/json") else {}
            data = body.get("data") or {}
            user = data.get("user") or {}
            tenants = [t.get("id") for t in data.get("tenants") or []]
            res(ok.status_code == 200 and bool(data.get("token")), f"{email}: API session issued (HTTP {ok.status_code}"
                f"{'' if ok.status_code == 200 else ', ' + str((body.get('error') or {}).get('code'))})")
            if ok.status_code == 200:
                res(user.get("role") == role and tenant in tenants, f"{email}: mapped to role {user.get('role')} in {tenants} (expected {role} @ {tenant})")
                me = c.get(f"{BASE}/v1/me", headers={"Authorization": f"Bearer {data['token']}"})
                res(me.status_code == 200, f"{email}: /v1/me with the OIDC session -> HTTP {me.status_code}")
    print(f"oidc checks failed: {fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
