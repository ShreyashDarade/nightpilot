"""Live model listing and the connection test, with the tenant's key supplied per call.

`list_models` returns the provider's own list (merged with catalog prices and recommendations) when a key is given, and the
bundled catalog otherwise or on ANY failure: it never raises and never carries provider text. `test_connection` makes one
cheap call (the same model-list request), bounded by a 10 s timeout, and returns a sanitized status. The backend caches both.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from triagepilot_schemas import AIModelInfo, AIProviderTestResult

from .egress import EgressDenied, EgressPolicy
from .openai_compat import CONNECT_TIMEOUT_S, http_error, transport_error
from .providers import _pooled_sdk_client, map_sdk_error
from .registry import PROVIDERS, ProviderSpec, catalog_models
from .runtime import HttpPool, default_pool
from .types import ProviderError

LIST_TIMEOUT_S = 10.0
MAX_MODELS = 200
_MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-/]{0,99}$")
_NOT_CHAT = ("embed", "whisper", "tts", "dall-e", "image", "audio", "realtime", "transcribe", "moderation", "search-preview", "sora", "computer-use", "davinci", "babbage")
_OPENAI_CHAT_PREFIXES = ("gpt-", "chatgpt-", "o1", "o3", "o4")


def _clean_name(v: Any, fallback: str) -> str:
    t = "".join(ch for ch in str(v) if ch.isprintable())[:80].strip() if isinstance(v, str) else ""
    return t or fallback


def _ctx(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 < v < 100_000_000 else None


def _items(data: Any) -> list[dict[str, Any]]:
    rows = data.get("data") if isinstance(data, dict) else None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _parse(spec: ProviderSpec, rows: list[dict[str, Any]]) -> list[AIModelInfo]:
    """Provider rows -> AIModelInfo, keeping only chat-capable models with a safe id; catalog data fills prices and advice."""
    out: dict[str, AIModelInfo] = {}
    for r in rows:
        mid = r.get("id")
        if not isinstance(mid, str) or not _MODEL_ID.match(mid):
            continue
        if spec.id == "openai" and (not mid.startswith(_OPENAI_CHAT_PREFIXES) or any(x in mid for x in _NOT_CHAT)):
            continue
        if spec.id == "mistral":
            caps = r.get("capabilities")
            if isinstance(caps, dict) and not caps.get("completion_chat", False):
                continue
            if r.get("archived"):
                continue
        ctx = _ctx(r.get("max_context_length") or r.get("context_length") or r.get("max_input_tokens"))
        known = spec.model(mid)
        if known is not None:
            info = known.info().model_copy(update={"source": "provider_api", "context_window": ctx or known.context_window})
        else:
            name = r.get("display_name") if spec.id == "anthropic" else r.get("name")
            info = AIModelInfo(id=mid, display_name=_clean_name(name, mid), context_window=ctx, source="provider_api")
        out[mid] = info
    # recommended models first, then the rest alphabetically
    return sorted(out.values(), key=lambda m: (not m.recommended_for, m.id))[:MAX_MODELS]


def _fetch(spec: ProviderSpec, api_key: str, *, region: str | None, pool: HttpPool, timeout_s: float, client: Any, base_url: str | None) -> list[AIModelInfo]:
    """One live list call. Raises ProviderError with a fixed, key-free message."""
    if spec.adapter == "anthropic_sdk":
        base = base_url or f"https://{spec.host(region)}"
        try:
            EgressPolicy(frozenset({spec.host(region)})).check(base)
        except EgressDenied as e:
            raise ProviderError("blocked", str(e), retryable=False) from e
        try:
            import anthropic
        except ImportError as e:
            raise ProviderError("unavailable", "the 'anthropic' package is not installed", retryable=False) from e
        try:
            c = client or _pooled_sdk_client(base, api_key)
            page = c.with_options(timeout=timeout_s).models.list(limit=1000)
            rows = [m if isinstance(m, dict) else {k: getattr(m, k, None) for k in ("id", "display_name", "max_input_tokens")} for m in getattr(page, "data", [])]
        except Exception as e:
            mapped = map_sdk_error(anthropic, e)
            if mapped is None:
                raise ProviderError("bad_response", "unexpected response from anthropic", retryable=False) from None
            raise mapped from e
        return _parse(spec, rows)

    host = spec.host(region)
    url = f"{(base_url or 'https://' + host).rstrip('/')}{spec.models_path}"
    try:
        EgressPolicy(frozenset({host})).check(url)
    except EgressDenied as e:
        raise ProviderError("blocked", str(e), retryable=False) from e
    try:
        r = pool.client(host).get(url, headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
                                  timeout=httpx.Timeout(timeout_s, connect=min(CONNECT_TIMEOUT_S, timeout_s)))
    except httpx.HTTPError as e:
        raise transport_error(spec, e) from None
    if r.status_code >= 400:
        raise http_error(spec, r.status_code, r.headers, r.content, secrets=(api_key,))
    try:
        data = r.json()
    except ValueError:
        raise ProviderError("bad_response", f"{spec.id} returned an unusable response (malformed JSON)", retryable=False) from None
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise ProviderError("bad_response", f"{spec.id} returned an unusable response (no model list)", retryable=False)
    return _parse(spec, _items(data))


def list_models_detailed(
    provider: str, api_key: str | None = None, *, region: str | None = None, pool: HttpPool | None = None, timeout_s: float = LIST_TIMEOUT_S,
    client: Any = None, base_url: str | None = None,
) -> tuple[list[AIModelInfo], str | None]:
    """(models, error_category). The category is None for a live list, or why the bundled catalog was returned instead."""
    spec = PROVIDERS.get(provider)
    if spec is None or not spec.hosted:
        return catalog_models(provider), None
    if not api_key:
        return catalog_models(provider), "no_key"
    try:
        live = _fetch(spec, api_key, region=region, pool=pool or default_pool(), timeout_s=min(timeout_s, LIST_TIMEOUT_S), client=client, base_url=base_url)
    except ProviderError as e:
        return catalog_models(provider), e.kind
    return (live, None) if live else (catalog_models(provider), "empty_list")


def list_models(provider: str, api_key: str | None = None, **kw: Any) -> list[AIModelInfo]:
    return list_models_detailed(provider, api_key, **kw)[0]


_STATUS = {"auth": "auth_failed", "quota": "rate_limited", "rate_limit": "rate_limited", "timeout": "unreachable", "connection": "unreachable",
           "server": "unreachable", "blocked": "unreachable", "unavailable": "unreachable", "bad_response": "bad_response", "bad_request": "bad_response", "refusal": "bad_response"}


def test_connection(
    provider: str, api_key: str | None, *, region: str | None = None, pool: HttpPool | None = None, timeout_s: float = LIST_TIMEOUT_S,
    client: Any = None, base_url: str | None = None,
) -> AIProviderTestResult:
    """One cheap authenticated call (the model list). The result says whether the key works and how fast the provider answers."""
    now = datetime.now(UTC)
    spec = PROVIDERS.get(provider)
    if spec is None:
        return AIProviderTestResult(provider="deterministic", ok=False, status="bad_response", error_category="unknown_provider", tested_at=now)
    if not spec.hosted:
        return AIProviderTestResult(provider=spec.id, ok=True, status="ok", latency_ms=0, tested_at=now)  # type: ignore[arg-type]
    if not api_key:
        return AIProviderTestResult(provider=spec.id, ok=False, status="auth_failed", error_category="no_key", tested_at=now)  # type: ignore[arg-type]
    t0 = time.monotonic()
    try:
        models = _fetch(spec, api_key, region=region, pool=pool or default_pool(), timeout_s=min(timeout_s, LIST_TIMEOUT_S), client=client, base_url=base_url)
    except ProviderError as e:
        return AIProviderTestResult(
            provider=spec.id, ok=False, status=_STATUS.get(e.kind, "bad_response"), latency_ms=int((time.monotonic() - t0) * 1000),  # type: ignore[arg-type]
            error_category=e.kind, tested_at=now,
        )
    return AIProviderTestResult(provider=spec.id, ok=True, status="ok", latency_ms=int((time.monotonic() - t0) * 1000), models_found=len(models), tested_at=now)  # type: ignore[arg-type]
