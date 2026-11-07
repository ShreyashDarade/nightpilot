"""HTTP hardening: security headers on every response, request body size limits enforced while streaming."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any
from urllib.parse import parse_qsl

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from triagepilot_api.core.admission import Gate, Shed, tier_of
from triagepilot_api.core.config import get_settings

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
    if path == "/v1/scans/repositories":
        return s.scan_archive_max_mb * 1024 * 1024 + 64 * 1024  # an uploaded archive (the multipart framing is a few hundred bytes)
    if path == "/v1/rules":
        return 2 * s.max_body_bytes  # an administrator's rule import: up to 512 KiB of YAML, which JSON escaping (every backslash, quote and newline) can double
    return s.max_ingest_body_bytes if path.startswith(("/v1/ingest", "/v1/rules/import", "/scim/")) else s.max_body_bytes


class InflightLimitMiddleware:
    """Admission control in front of the whole app (the logic is in ``admission``): an adaptive concurrency limit per pool, a short wait cap, and tiers that decide who is refused first.

    Why a cap at all: a request holds a database connection from authentication until its response is written, but its handler runs on a worker thread that may not be free yet. With more
    requests in flight than pool connections, every connection ends up held by a request that is still waiting for a thread, while the threads that ARE running wait for a connection: a
    deadlock that only the pool timeout ends (the "QueuePool limit reached" collapse seen under load). Capping requests in flight at the pool size makes that state unreachable. Why the
    cap ADAPTS and the wait is SHORT: see ``admission`` (gate r10: a fixed 14 slots and a 5 s queue let a saturated host stay saturated). Pools: ``console`` (the rest), ``ingest``
    (``/v1/ingest/``: a flood of ingest calls can only ever 503 other ingest calls, never the console) and ``internal`` (``/internal/v1/``: the investigation worker's tool calls keep
    their own few slots). Health, readiness and metrics are exempt. A refused request gets 503 + ``Retry-After`` (computed from the queue and the recent throughput) + ``X-Shed``
    (the reason) + ``X-Shed-Tier``."""

    EXEMPT = ("/healthz", "/readyz", "/metrics")

    def __init__(self, app: ASGIApp):
        self.app = app
        self._gates: dict[str, Gate] = {}
        self._key: tuple[Any, ...] | None = None

    def _gates_for(self) -> dict[str, Gate]:
        """Budgets out of the pool, rebuilt when a setting changes (tests change them at run time)."""
        s = get_settings()
        size = max(2, s.max_inflight or s.db_pool_size)
        ing = min(size - 1, s.ingest_inflight or max(2, size // 3))
        key = (size, ing, s.inflight_min, s.inflight_wait_s, s.ingest_inflight_wait_s, s.internal_inflight, s.internal_inflight_wait_s, s.adaptive_inflight, s.inflight_tier0_reserve, s.inflight_queue_budget_s, s.inflight_queue_budget_tier1_s)
        if key != self._key:
            internal = max(1, s.internal_inflight)
            self._gates = {
                "console": Gate("console", min_limit=s.inflight_min, max_limit=max(1, size - ing), wait_cap_s=s.inflight_wait_s, reserve=max(0, s.inflight_tier0_reserve), adaptive=s.adaptive_inflight,
                                 queue_budget_s=s.inflight_queue_budget_s, queue_budget_tier1_s=s.inflight_queue_budget_tier1_s if s.inflight_queue_budget_s > 0 else 0.0),
                "ingest": Gate("ingest", min_limit=2, max_limit=max(1, ing), wait_cap_s=s.ingest_inflight_wait_s, adaptive=s.adaptive_inflight,
                                queue_budget_s=2 * s.inflight_queue_budget_s if s.inflight_queue_budget_s > 0 else 0.0),
                "internal": Gate("internal", min_limit=internal, max_limit=internal, wait_cap_s=s.internal_inflight_wait_s, adaptive=False),
            }
            self._key = key
        return self._gates

    @staticmethod
    def _pool_and_tier(path: str) -> tuple[str, int]:
        if path.startswith("/internal/v1/"):
            return "internal", 0
        if path.startswith("/v1/ingest/"):
            return "ingest", 1
        return "console", tier_of(path)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in self.EXEMPT:
            await self.app(scope, receive, send)
            return
        from triagepilot_api.core import metrics

        pool, tier = self._pool_and_tier(scope["path"])
        gate = self._gates_for()[pool]
        waited = time.monotonic()
        try:
            ticket = await gate.acquire(tier)
        except Shed as shed:
            metrics.INFLIGHT_WAIT.labels(pool).observe(time.monotonic() - waited)
            metrics.SHED.labels(pool, str(shed.tier), shed.reason).inc()
            metrics.RATE_LIMITED.labels("inflight", "server").inc()
            metrics.INFLIGHT_LIMIT.labels(pool).set(gate.limit)
            body = json.dumps({"error": {"code": "SERVICE_BUSY", "message": "The service is busy; retry shortly", "details": []}, "meta": {"request_id": "req_none"}}).encode()
            await send({"type": "http.response.start", "status": 503, "headers": [(b"content-type", b"application/json"), (b"retry-after", str(shed.retry_after_s).encode()),
                                                                                (b"x-shed", shed.reason.encode()), (b"x-shed-tier", str(shed.tier).encode()),
                                                                                (b"content-length", str(len(body)).encode()), (b"cache-control", b"no-store")]})
            await send({"type": "http.response.body", "body": body})
            return
        metrics.INFLIGHT_WAIT.labels(pool).observe(ticket.waited_s)
        metrics.INFLIGHT_USED.labels(pool).inc()
        try:
            await self.app(scope, receive, send)
        finally:
            metrics.INFLIGHT_USED.labels(pool).dec()
            gate.release(ticket)
            metrics.INFLIGHT_LIMIT.labels(pool).set(gate.limit)
            metrics.INFLIGHT_QUEUE.labels(pool).set(gate.queue_depth)


DRAIN_MAX_BYTES = 8 * 1024 * 1024  # an oversized request is read and discarded up to this many bytes before the 413 goes out (a client that is still sending gets a clean answer, not a reset)
DRAIN_TIMEOUT_S = 5.0


async def drain_body(receive: Receive, max_bytes: int = DRAIN_MAX_BYTES, timeout_s: float = DRAIN_TIMEOUT_S) -> None:
    """Read and discard what the client is still sending, bounded in bytes and time. Answering 413 while the client is mid-upload makes the server close a socket whose receive
    buffer is not empty, which TCP turns into a reset: the client (or Caddy in front of it) then sees a dropped connection or an empty 502 instead of the 413 envelope."""
    total, end = 0, time.monotonic() + timeout_s
    while True:
        try:
            msg = await asyncio.wait_for(receive(), timeout=max(0.01, end - time.monotonic()))
        except TimeoutError:
            return
        if msg["type"] != "http.request":
            return
        total += len(msg.get("body", b""))
        if not msg.get("more_body", False) or total > max_bytes:
            return


class BodyLimitMiddleware:
    """413 when a request body exceeds its limit. Checked on Content-Length up front AND on the bytes actually received (a chunked or
    lying client cannot dodge it). The handler never sees more than the limit. The rest of an oversized body is drained (bounded) before the
    413 is sent, so the client always receives the envelope."""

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
            if int(cl) <= DRAIN_MAX_BYTES:
                await drain_body(receive)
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
                    await drain_body(receive)
                    await self._reject(scope, send, limit)
                return  # drop the application's own (400/500) answer to the aborted request
            await send(message)

        try:
            await self.app(scope, counting_receive, guarded_send)
        except Exception:  # noqa: BLE001
            if not exceeded:
                raise
        if exceeded and not rejected:
            await drain_body(receive)
            await self._reject(scope, send, limit)

    @staticmethod
    async def _reject(scope: Scope, send: Send, limit: int) -> None:
        body = json.dumps({"error": {"code": "PAYLOAD_TOO_LARGE", "message": f"request body exceeds {limit} bytes", "details": []},
                           "meta": {"request_id": "req_rejected"}}).encode()
        await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                                                                              (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})


MAX_QUERY_PARAMS = 100


class QueryGuardMiddleware:
    """400 on a request that repeats a query parameter (``?limit=1&limit=1000``) or carries an absurd number of them.

    Frameworks, proxies and WAFs disagree on which duplicate wins (Starlette takes the last, others the first, some join them): a parameter-pollution gap between a check
    and the handler. No operation of this API takes a repeated parameter (tests/contract/test_api_query_params.py fails if an array-typed query parameter appears in the OpenAPI,
    which is the moment to give this middleware a per-route allowance), so the one safe answer is to refuse, before routing, authentication or any handler runs.
    The refusal names the parameter, never a value."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        raw = scope.get("query_string", b"") if scope["type"] == "http" else b""
        if raw and b"&" in raw:
            try:
                pairs = parse_qsl(raw.decode("latin-1"), keep_blank_values=True, max_num_fields=MAX_QUERY_PARAMS)
            except ValueError:
                await self._reject(scope, send, "too many query parameters", [])
                return
            seen: set[str] = set()
            repeated: list[str] = []
            for key, _ in pairs:
                if key in seen and key not in repeated:
                    repeated.append(key)
                seen.add(key)
            if repeated:
                await self._reject(scope, send, "a query parameter was given more than once", [{"parameter": k[:64]} for k in repeated[:10]])
                return
        await self.app(scope, receive, send)

    @staticmethod
    async def _reject(scope: Scope, send: Send, message: str, details: list[dict[str, str]]) -> None:
        rid = (scope.get("state") or {}).get("request_id") or "req_rejected"
        body = json.dumps({"error": {"code": "DUPLICATE_QUERY_PARAMETER" if details else "TOO_MANY_QUERY_PARAMETERS", "message": message, "details": details},
                           "meta": {"request_id": rid}}).encode()
        await send({"type": "http.response.start", "status": 400, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})
