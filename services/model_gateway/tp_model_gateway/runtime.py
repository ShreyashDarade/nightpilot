"""Process-level state shared by per-run gateways: circuit breakers per (tenant, provider) and pooled HTTP clients.

A gateway is built per run from (settings, purpose, key), so anything that must outlive one run lives here. Neither
structure holds a credential: breakers hold counters, and pooled clients carry no auth (the key is a per-request header).
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx


@dataclass
class _Breaker:
    fails: int = 0
    open_until: float | None = None


class BreakerRegistry:
    """Consecutive-failure circuit breakers keyed by (scope, provider). One tenant's bad key or outage never trips another's."""

    def __init__(self, *, threshold: int = 3, cooldown_s: float = 30.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.threshold, self.cooldown_s, self._clock = threshold, cooldown_s, clock
        self._b: dict[tuple[str, str], _Breaker] = {}
        self._lock = threading.Lock()

    def is_open(self, scope: str, provider: str) -> bool:
        with self._lock:
            b = self._b.get((scope, provider))
            if b is None or b.open_until is None:
                return False
            if self._clock() >= b.open_until:  # half-open: let the next call through with a clean count
                b.open_until, b.fails = None, 0
                return False
            return True

    def failure(self, scope: str, provider: str) -> None:
        with self._lock:
            b = self._b.setdefault((scope, provider), _Breaker())
            b.fails += 1
            if b.fails >= self.threshold:
                b.open_until = self._clock() + self.cooldown_s

    def success(self, scope: str, provider: str) -> None:
        with self._lock:
            b = self._b.get((scope, provider))
            if b is not None:
                b.fails, b.open_until = 0, None

    def reset(self, scope: str, provider: str | None = None) -> None:
        """Forget failures, e.g. after a tenant replaces a key that was failing."""
        with self._lock:
            for k in [k for k in self._b if k[0] == scope and (provider is None or k[1] == provider)]:
                del self._b[k]

    def snapshot(self) -> dict[str, dict[str, object]]:
        with self._lock:
            return {f"{s}/{p}": {"fails": b.fails, "open": b.open_until is not None} for (s, p), b in self._b.items()}


_DEFAULT_BREAKERS = BreakerRegistry()


def default_breakers() -> BreakerRegistry:
    return _DEFAULT_BREAKERS


class HttpPool:
    """One keep-alive `httpx.Client` per provider host, reused across calls, runs and tenants.

    Reusing connections removes a TCP+TLS handshake (typically 100-300 ms) from every call after the first. The clients
    carry no credentials and no per-call timeout; both are supplied per request. `transport` is for tests.
    """

    def __init__(self, *, transport: httpx.BaseTransport | None = None, max_keepalive: int = 10, keepalive_expiry_s: float = 30.0) -> None:
        self._transport = transport
        self._limits = httpx.Limits(max_keepalive_connections=max_keepalive, max_connections=max_keepalive * 2, keepalive_expiry=keepalive_expiry_s)
        self._clients: dict[str, httpx.Client] = {}
        self._lock = threading.Lock()
        self.created = 0  # how many clients were ever built (tests assert reuse)

    def client(self, host: str) -> httpx.Client:
        with self._lock:
            c = self._clients.get(host)
            if c is None:
                c = httpx.Client(transport=self._transport, limits=self._limits, follow_redirects=False)  # never follow a redirect: the Authorization header must not leave the provider host
                self._clients[host] = c
                self.created += 1
            return c

    def close(self) -> None:
        with self._lock:
            for c in self._clients.values():
                c.close()
            self._clients.clear()


_DEFAULT_POOL = HttpPool()


def default_pool() -> HttpPool:
    return _DEFAULT_POOL


def reset_provider_state(tenant_id: str, provider: str | None = None) -> None:
    """Call when a tenant sets or removes a key: a breaker opened by the old key must not block the new one."""
    _DEFAULT_BREAKERS.reset(tenant_id, provider)
