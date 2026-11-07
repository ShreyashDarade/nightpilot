"""Rate limiting: per client IP and per tenant, per category (auth, ingest, search, export), answered with 429 ``RATE_LIMITED`` + ``Retry-After``.

* Fixed windows, counted in-process by default; with ``TP_REDIS_URL`` the counters live in Redis so several API processes share them.
* The client IP is the socket peer, unless the peer is a configured trusted proxy (``TP_TRUSTED_PROXIES``), in which case the right-most
  ``X-Forwarded-For`` entry that is not itself a trusted proxy is used. A forged header from an untrusted peer is ignored.
* Limits are defaults overridable through ``TP_RATE_LIMITS`` (JSON ``{"ingest": {"tenant": [1200, 60]}}``: [count, window seconds]).
* Every tenant-scoped refusal is audited once per window per key (so an attack cannot flood the audit log), without the request body.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, Request

from triagepilot_api.auth.request_context import RequestContext, current
from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.core.errors import ApiError

# category -> scope -> (count, window_s). "ip" applies before authentication; "tenant"/"user" after.
DEFAULTS: dict[str, dict[str, tuple[int, int]]] = {
    "auth": {"ip": (30, 60)},
    "callback": {"ip": (300, 60)},  # bridge confirmations; a flood of bad tokens is still bounded per IP
    "scim": {"ip": (600, 60)},  # an IdP syncing a large directory is chatty; bad tokens are still bounded per IP
    "ingest": {"ip": (600, 60), "tenant": (1200, 60)},
    "search": {"ip": (3000, 60), "tenant": (3000, 60), "user": (600, 60)},  # a console polls several lists per second: per USER 10/s, per tenant 50/s
    "export": {"ip": (60, 60), "tenant": (20, 60), "user": (10, 60)},
}


@dataclass
class Decision:
    allowed: bool
    limit: int
    remaining: int
    reset_s: int


class MemoryBackend:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._w: dict[str, tuple[int, float]] = {}

    def hit(self, key: str, limit: int, window_s: int) -> Decision:
        now = time.monotonic()
        with self._lock:
            count, start = self._w.get(key, (0, now))
            if now - start >= window_s:
                count, start = 0, now
            count += 1
            self._w[key] = (count, start)
            if len(self._w) > 50_000:  # bound memory under a key-spraying attack
                for k in [k for k, (_, st) in self._w.items() if now - st >= window_s][:10_000]:
                    self._w.pop(k, None)
        reset = max(1, int(window_s - (now - start)))
        return Decision(count <= limit, limit, max(0, limit - count), reset)

    def reset(self) -> None:
        with self._lock:
            self._w.clear()


class RedisBackend:
    """Shared fixed-window counters: INCR + EXPIRE (atomic enough for rate limiting; a crash between the two leaves a key with a TTL set next hit)."""

    def __init__(self, url: str):
        import redis

        self._r = redis.Redis.from_url(url, socket_timeout=0.2, socket_connect_timeout=0.5)

    def hit(self, key: str, limit: int, window_s: int) -> Decision:
        rk = f"tp:rl:{key}:{int(time.time() // window_s)}"
        pipe = self._r.pipeline()
        pipe.incr(rk)
        pipe.expire(rk, window_s + 1)
        count = int(pipe.execute()[0])
        reset = max(1, window_s - int(time.time()) % window_s)
        return Decision(count <= limit, limit, max(0, limit - count), reset)

    def reset(self) -> None:  # tests only
        for k in self._r.scan_iter("tp:rl:*"):
            self._r.delete(k)


_backend: Any = None
_backend_lock = threading.Lock()
_audit_seen: dict[str, float] = {}


def backend(settings: Settings | None = None) -> Any:  # noqa: ANN401
    global _backend
    with _backend_lock:
        if _backend is None:
            s = settings or get_settings()
            if s.redis_url:
                try:
                    b = RedisBackend(s.redis_url)
                    b._r.ping()
                    _backend = b
                except Exception:  # noqa: BLE001 - limits must still work (per process) if Redis is down
                    _backend = MemoryBackend()
            else:
                _backend = MemoryBackend()
        return _backend


def set_backend(b: Any) -> None:  # noqa: ANN401
    global _backend
    with _backend_lock:
        _backend = b
        _audit_seen.clear()


def limits_for(category: str, settings: Settings | None = None) -> dict[str, tuple[int, int]]:
    s = settings or get_settings()
    out = dict(DEFAULTS.get(category, {}))
    if s.rate_limits:
        try:
            for scope, pair in (json.loads(s.rate_limits).get(category) or {}).items():
                out[scope] = (int(pair[0]), int(pair[1]))
        except (ValueError, TypeError, IndexError, AttributeError):
            pass  # a malformed override is ignored (the prod profile rejects it at boot)
    return out


# ------------------------------------------------------------------ client address


def _trusted(s: Settings) -> list[Any]:
    nets = []
    for raw in (s.trusted_proxies or "").split(","):
        raw = raw.strip()
        if raw:
            try:
                nets.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                continue
    return nets


def client_ip(request: Request, settings: Settings | None = None) -> str:
    s = settings or get_settings()
    peer = request.client.host if request.client else "-"
    nets = _trusted(s)
    if not nets:
        return peer
    try:
        if not any(ipaddress.ip_address(peer) in n for n in nets):
            return peer  # not our proxy: never believe its X-Forwarded-For
    except ValueError:
        return peer
    hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):  # right-most hop that is not one of our own proxies = the real client
        try:
            if not any(ipaddress.ip_address(hop) in n for n in nets):
                return hop
        except ValueError:
            return peer
    return peer


# ------------------------------------------------------------------ enforcement


def _deny(d: Decision, scope: str, category: str) -> ApiError:
    from triagepilot_api.core import metrics

    metrics.RATE_LIMITED.labels(category, scope).inc()
    err = ApiError("RATE_LIMITED", f"Too many {category} requests; try again in {d.reset_s} seconds")
    err.headers = {"Retry-After": str(d.reset_s), "X-RateLimit-Limit": str(d.limit), "X-RateLimit-Remaining": "0", "X-RateLimit-Scope": scope}
    return err


def enabled(settings: Settings | None = None) -> bool:
    s = settings or get_settings()
    return s.rate_limits_enabled if s.rate_limits_enabled is not None else s.env != "test"  # the shared test suite hammers one process


def check(category: str, scope: str, key: str, settings: Settings | None = None) -> Decision | None:
    if not enabled(settings):
        return None
    cfg = limits_for(category, settings).get(scope)
    if cfg is None:
        return None
    return backend(settings).hit(f"{category}:{scope}:{key}", cfg[0], cfg[1])


def limit_ip(category: str) -> Callable[..., None]:
    """Dependency for unauthenticated endpoints: limits per client IP."""

    def dep(request: Request) -> None:
        d = check(category, "ip", client_ip(request))
        if d is not None and not d.allowed:
            raise _deny(d, "ip", category)

    return dep


def limit(category: str) -> Callable[..., None]:
    """Dependency for authenticated endpoints: per IP, per tenant and per user (whichever the category defines)."""

    def dep(request: Request, ctx: RequestContext = Depends(current)) -> None:
        for scope, key in (("ip", client_ip(request)), ("tenant", ctx.tenant_id), ("user", f"{ctx.tenant_id}:{ctx.user_id}")):
            d = check(category, scope, key)
            if d is not None and not d.allowed:
                window_key = f"{category}:{scope}:{key}:{int(time.time() // 60)}"
                if window_key not in _audit_seen:  # once per key per minute: an attacker cannot flood the audit log
                    _audit_seen[window_key] = time.time()
                    if len(_audit_seen) > 5000:
                        _audit_seen.clear()
                    ctx.deferred_audits.append(dict(action="security.rate_limited", resource=f"category:{category}", result="denied",
                                                    details={"scope": scope, "limit": d.limit, "path": request.url.path[:120]}))
                raise _deny(d, scope, category)

    return dep
