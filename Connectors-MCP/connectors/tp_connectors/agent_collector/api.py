"""The collector's client for the TriagePilot API: sign-in with a dedicated service user, batches to ``POST /v1/ingest/events`` (source ``agent``) and the status heartbeat.

Every call returns an :class:`Outcome` with a sanitized ``category`` (never a URL, header, body or credential), so the caller can decide: ``ok``; ``retry`` (429, 5xx, network: back off, honour
Retry-After); ``auth`` (sign-in refused: wait, never hammer); ``forbidden`` (the user lacks ingest:write); ``poison`` (the API refused the content itself: 400/413/422, split the batch).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

TOKEN_REFRESH_S = 600.0  # the access token lives 15 minutes; a new sign-in (after logging the old session out) happens well before
MAX_RETRY_AFTER_S = 300.0


@dataclass
class Outcome:
    kind: str  # ok | retry | auth | forbidden | poison
    status: int = 0
    data: dict[str, Any] = field(default_factory=dict)
    retry_after: float | None = None
    category: str = ""


def _code(r: httpx.Response) -> str:
    try:
        return str(((r.json() or {}).get("error") or {}).get("code") or "")[:40]
    except ValueError:
        return ""


def _retry_after(r: httpx.Response) -> float | None:
    try:
        return min(max(float(r.headers.get("retry-after", "")), 0.0), MAX_RETRY_AFTER_S)
    except ValueError:
        return None


def sign(secret: str, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


class ApiClient:
    def __init__(self, client: httpx.Client, *, email: str, read_password: Callable[[], str], read_signing_secret: Callable[[], str | None] = lambda: None,
                 clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time):
        self._c, self._email, self._read_password, self._read_signing = client, email, read_password, read_signing_secret
        self._clock, self._wall = clock, wall
        self._token = ""
        self._token_at = 0.0
        self._lock = threading.Lock()

    # -- sign-in -------------------------------------------------------------------------------------------------------------------------------------------------

    def _login(self) -> Outcome | None:
        """Sign in (after ending the previous session). None = signed in; otherwise the refusal."""
        old = self._token
        if old:
            try:
                self._c.post("/v1/auth/logout", headers={"Authorization": f"Bearer {old}"})  # best effort: do not leave one session behind per renewal
            except httpx.HTTPError:
                pass
            self._token = ""
        try:
            pw = self._read_password()
            r = self._c.post("/v1/auth/login", json={"email": self._email, "password": pw})
        except httpx.HTTPError as exc:
            return Outcome("retry", category=f"login_{type(exc).__name__}"[:40])
        except Exception:  # noqa: BLE001 - an unreadable password file; the message could hold a path, keep only the fact
            return Outcome("auth", category="password_file")
        if r.status_code == 200:
            try:
                self._token = str(r.json()["data"]["token"])
            except (ValueError, KeyError, TypeError):
                return Outcome("retry", status=200, category="login_malformed")
            self._token_at = self._clock()
            return None
        if r.status_code == 429 or r.status_code >= 500:
            return Outcome("retry", status=r.status_code, retry_after=_retry_after(r), category=f"login_http_{r.status_code}")
        return Outcome("auth", status=r.status_code, category="login_refused")

    def _bearer(self) -> tuple[dict[str, str] | None, Outcome | None]:
        with self._lock:
            if not self._token or self._clock() - self._token_at > TOKEN_REFRESH_S:
                refused = self._login()
                if refused is not None:
                    return None, refused
            return {"Authorization": f"Bearer {self._token}"}, None

    def _force_login(self) -> Outcome | None:
        with self._lock:
            return self._login()

    # -- calls -----------------------------------------------------------------------------------------------------------------------------------------------------

    def _post(self, path: str, body: bytes, extra: dict[str, str], *, signed: bool) -> Outcome:
        for attempt in (0, 1):
            headers, refused = self._bearer()
            if refused is not None:
                return refused
            assert headers is not None
            headers = {**headers, "Content-Type": "application/json", **extra}
            if signed:
                secret = self._read_signing()
                if secret:
                    ts = str(int(self._wall()))
                    headers.update({"X-TP-Timestamp": ts, "X-TP-Signature": sign(secret, ts, body)})
            try:
                r = self._c.post(path, content=body, headers=headers)
            except httpx.HTTPError as exc:
                return Outcome("retry", category=type(exc).__name__[:40])
            if r.status_code == 401 and attempt == 0:
                refused = self._force_login()  # an expired or revoked token: one fresh sign-in, then the same request again
                if refused is not None:
                    return refused
                continue
            return self._classify(r)
        return Outcome("auth", status=401, category="unauthorized")

    @staticmethod
    def _classify(r: httpx.Response) -> Outcome:
        s = r.status_code
        if s in (200, 201, 202):
            try:
                data = (r.json() or {}).get("data") or {}
            except ValueError:
                data = {}
            return Outcome("ok", status=s, data=data if isinstance(data, dict) else {})
        code = _code(r)
        if s == 401:
            return Outcome("auth", status=s, category="unauthorized")
        if s == 403:
            return Outcome("forbidden", status=s, category=code or "forbidden")
        if s == 429 or s >= 500:
            return Outcome("retry", status=s, retry_after=_retry_after(r), category=code or f"http_{s}")  # includes the API's 503 SERVICE_BUSY and CONNECTOR_UNAVAILABLE
        if s in (400, 413, 422):
            return Outcome("poison", status=s, category=code or f"http_{s}")
        return Outcome("retry", status=s, category=code or f"http_{s}")

    def post_events(self, events: list[dict[str, Any]], *, source: str = "agent") -> Outcome:
        body = json.dumps({"source": source, "events": events}, separators=(",", ":"), ensure_ascii=False).encode()
        key = "ac-" + hashlib.sha256(body).hexdigest()[:40]  # the same batch always carries the same key: a retry after a lost answer is answered from the stored result
        return self._post("/v1/ingest/events", body, {"Idempotency-Key": key}, signed=True)

    def heartbeat(self, payload: dict[str, Any]) -> Outcome:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
        return self._post("/v1/agents/collector/heartbeat", body, {}, signed=False)
