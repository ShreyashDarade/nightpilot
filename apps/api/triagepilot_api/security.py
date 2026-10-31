"""HTTP hardening: security headers on every response, request body size limits enforced while streaming."""

from __future__ import annotations

import asyncio
import json
import time

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .config import get_settings

_JSON_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
_HTML_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def hsts_applies(scope: Scope) -> bool:
    """Only over HTTPS: directly in prod, or when a trusted proxy says the client used https."""
    s = get_settings()
    if s.env == "prod":
        return True
    headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
    return headers.get("x-forwarded-proto", "") == "https" and bool(s.trusted_proxies)


class SecurityHeadersMiddleware:
    """Adds the headers an API response must carry. CSP is for the few HTML responses (the print-ready report export); the rest is JSON."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        hsts = hsts_applies(scope)

        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [(k, v) for k, v in message.get("headers", [])]
                existing = {k.lower() for k, _ in headers}
                ctype = next((v.decode() for k, v in headers if k.lower() == b"content-type"), "")
                add = {
                    b"x-content-type-options": b"nosniff",
                    b"x-frame-options": b"DENY",
                    b"referrer-policy": b"no-referrer",
                    b"cross-origin-resource-policy": b"same-site",
                    b"permissions-policy": b"camera=(), microphone=(), geolocation=(), payment=()",
                    b"content-security-policy": (_HTML_CSP if ctype.startswith("text/html") else _JSON_CSP).encode(),
                }
                if hsts:
                    add[b"strict-transport-security"] = b"max-age=63072000; includeSubDomains"
                for k, v in add.items():
                    if k not in existing:
                        headers.append((k, v))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, wrapped)


def body_limit_for(path: str) -> int:
    s = get_settings()
    return s.max_ingest_body_bytes if path.startswith(("/v1/ingest", "/v1/rules/import", "/scim/")) else s.max_body_bytes


class InflightLimitMiddleware:
    """At most ``max_inflight`` requests are being served at once; the rest wait (bounded) for a slot, then get 503 + Retry-After.

    Why: a request holds a database connection from authentication until its response is written, but its handler runs on a worker thread that may not be free yet.
    With more requests in flight than pool connections, every connection ends up held by a request that is still waiting for a thread, while the threads that ARE
    running wait for a connection: a deadlock that only the pool timeout ends (the "QueuePool limit reached" collapse seen under load). Capping requests in flight at
    the pool size makes that state unreachable and turns overload into a short queue and an honest 503, not minutes of stalls. Health, readiness and metrics are exempt."""

    EXEMPT = ("/healthz", "/readyz", "/metrics")

    def __init__(self, app: ASGIApp):
        self.app = app
        self._sem: dict[str, asyncio.Semaphore] = {}
        self._size: tuple[int, int] = (0, 0)

    def _semaphore(self, ingest: bool) -> asyncio.Semaphore:
        """Two budgets out of the pool: /v1/ingest requests have their own, so a flood of ingest calls can only ever 503 other ingest calls, never the console."""
        s = get_settings()
        size = max(2, s.max_inflight or s.db_pool_size)
        ing = min(size - 1, s.ingest_inflight or max(2, size // 3))
        if not self._sem or (size, ing) != self._size:
            self._sem = {"ingest": asyncio.Semaphore(max(1, ing)), "console": asyncio.Semaphore(max(1, size - ing))}
            self._size = (size, ing)
        return self._sem["ingest" if ingest else "console"]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in self.EXEMPT:
            await self.app(scope, receive, send)
            return
        pool = "ingest" if scope["path"].startswith("/v1/ingest/") else "console"
        sem = self._semaphore(pool == "ingest")
        from . import metrics

        waited = time.monotonic()
        try:
            await asyncio.wait_for(sem.acquire(), timeout=get_settings().inflight_wait_s)
            metrics.INFLIGHT_WAIT.labels(pool).observe(time.monotonic() - waited)
        except TimeoutError:
            metrics.INFLIGHT_WAIT.labels(pool).observe(time.monotonic() - waited)
            from .metrics import RATE_LIMITED

            RATE_LIMITED.labels("inflight", "server").inc()
            body = json.dumps({"error": {"code": "SERVICE_BUSY", "message": "The service is busy; retry shortly", "details": []}, "meta": {"request_id": "req_none"}}).encode()
            await send({"type": "http.response.start", "status": 503, "headers": [(b"content-type", b"application/json"), (b"retry-after", b"2"),
                                                                                (b"content-length", str(len(body)).encode()), (b"cache-control", b"no-store")]})
            await send({"type": "http.response.body", "body": body})
            return
        metrics.INFLIGHT_USED.labels(pool).inc()
        try:
            await self.app(scope, receive, send)
        finally:
            metrics.INFLIGHT_USED.labels(pool).dec()
            sem.release()


class BodyLimitMiddleware:
    """413 when a request body exceeds its limit. Checked on Content-Length up front AND on the bytes actually received (a chunked or
    lying client cannot dodge it). The handler never sees more than the limit."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        limit = body_limit_for(scope["path"])
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        cl = headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > limit:
            await self._reject(scope, send, limit)
            return
        seen = 0
        exceeded = False
        rejected = False

        async def counting_receive() -> Message:
            nonlocal seen, exceeded
            if exceeded:
                return {"type": "http.disconnect"}
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    exceeded = True  # the handler sees a disconnect and stops reading; whatever it answers is replaced by the 413 below
                    return {"type": "http.disconnect"}
            return msg

        async def guarded_send(message: Message) -> None:
            nonlocal rejected
            if exceeded:
                if not rejected:
                    rejected = True
                    await self._reject(scope, send, limit)
                return  # drop the application's own (400/500) answer to the aborted request
            await send(message)

        try:
            await self.app(scope, counting_receive, guarded_send)
        except Exception:  # noqa: BLE001
            if not exceeded:
                raise
        if exceeded and not rejected:
            await self._reject(scope, send, limit)

    @staticmethod
    async def _reject(scope: Scope, send: Send, limit: int) -> None:
        body = json.dumps({"error": {"code": "PAYLOAD_TOO_LARGE", "message": f"request body exceeds {limit} bytes", "details": []},
                           "meta": {"request_id": "req_rejected"}}).encode()
        await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                                                              (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})
