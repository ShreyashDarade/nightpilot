"""Hosted (Anthropic Claude) and local (Ollama / OpenAI-compatible) providers.

Keys and endpoints come from the environment only; nothing is hardcoded.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import OrderedDict
from typing import Any

import httpx

from . import registry
from .egress import ANTHROPIC_DEFAULT_HOST, EgressDenied, EgressPolicy
from .types import LLMRequest, LLMResponse, ProviderError

DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"

def price_for(model: str) -> tuple[float, float] | None:
    """(input, output) USD per million tokens, or None when the price is unknown. Prices come from the catalog
    (`registry`, official pricing page). TRIAGEPILOT_PRICE_IN_PER_MTOK / _OUT_ override them for an operator who negotiated rates."""
    env_in, env_out = os.getenv("TRIAGEPILOT_PRICE_IN_PER_MTOK"), os.getenv("TRIAGEPILOT_PRICE_OUT_PER_MTOK")
    if env_in and env_out:
        return float(env_in), float(env_out)
    p = registry.price_for("anthropic", model)
    return (p.input, p.output) if p else None


def cost_usd(model: str, input_tokens: int, output_tokens: int) -> float | None:
    """Cost of one call, or None when the model's price is unknown (reported as "unmetered", never guessed)."""
    env = price_for(model) if os.getenv("TRIAGEPILOT_PRICE_IN_PER_MTOK") and os.getenv("TRIAGEPILOT_PRICE_OUT_PER_MTOK") else None
    if env is not None:
        return round(input_tokens / 1e6 * env[0] + output_tokens / 1e6 * env[1], 6)
    p = registry.price_for("anthropic", model)
    return p.cost(input_tokens, output_tokens) if p else None


# One SDK client per (base URL, key digest), reused across calls and runs: keeps the connection pool (and TLS session) warm.
_clients: OrderedDict[tuple[str, str], Any] = OrderedDict()
_clients_lock = threading.Lock()
_MAX_CLIENTS = 16


def _pooled_sdk_client(base_url: str, api_key: str) -> Any:
    import anthropic

    k = (base_url, hashlib.sha256(api_key.encode()).hexdigest())
    with _clients_lock:
        c = _clients.get(k)
        if c is not None:
            _clients.move_to_end(k)
            return c
        c = anthropic.Anthropic(api_key=api_key, base_url=base_url, max_retries=0, timeout=30.0)
        _clients[k] = c
        while len(_clients) > _MAX_CLIENTS:
            _clients.popitem(last=False)
        return c


class AnthropicProvider:
    """Claude via the official `anthropic` SDK. The SDK's own retries are disabled: the gateway owns retry policy."""

    name = "anthropic"
    is_hosted = True

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        max_output_tokens: int | None = None,
        effort: str | None = None,
        fallbacks: bool | None = None,
        client: Any = None,
        egress: EgressPolicy | None = None,
        base_url: str | None = None,
    ) -> None:
        self.base_url = base_url or os.getenv("ANTHROPIC_BASE_URL") or f"https://{ANTHROPIC_DEFAULT_HOST}"
        self.egress = egress
        self.model = model or os.getenv("TRIAGEPILOT_ANTHROPIC_MODEL") or DEFAULT_ANTHROPIC_MODEL
        self.max_output_tokens = max_output_tokens or int(os.getenv("TRIAGEPILOT_ANTHROPIC_MAX_TOKENS", "16000"))
        self.effort = effort or os.getenv("TRIAGEPILOT_ANTHROPIC_EFFORT") or None
        # Server-side refusal fallback: security content can trip cyber classifiers; opt out with =0.
        self.fallbacks = fallbacks if fallbacks is not None else os.getenv("TRIAGEPILOT_ANTHROPIC_FALLBACKS", "1") != "0"
        self._api_key = api_key if api_key is not None else os.getenv("ANTHROPIC_API_KEY")
        self._client = client

    def __repr__(self) -> str:  # never reveals the key
        return f"<AnthropicProvider model={self.model}>"

    def _get_client(self, timeout_s: float) -> Any:
        if self._client is not None:
            return self._client
        try:
            import anthropic  # noqa: F401  (availability check; the pooled client imports it itself)
        except ImportError as e:  # optional dependency
            raise ProviderError("unavailable", "the 'anthropic' package is not installed", retryable=False) from e
        if not self._api_key:
            raise ProviderError("auth", "ANTHROPIC_API_KEY is not set", retryable=False)
        return _pooled_sdk_client(self.base_url, self._api_key)

    def complete(self, req: LLMRequest, *, timeout_s: float) -> LLMResponse:
        if self.egress is not None:
            try:
                self.egress.check(self.base_url)
            except EgressDenied as e:
                raise ProviderError("blocked", str(e), retryable=False) from e
        client = self._get_client(timeout_s)
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": min(max(req.max_tokens, 1024), self.max_output_tokens) if self.max_output_tokens else req.max_tokens,
            "system": req.system,
            "messages": [{"role": "user", "content": req.prompt}],
        }
        extra_body: dict[str, Any] = {}
        extra_headers: dict[str, str] = {}
        if self.effort:
            extra_body["output_config"] = {"effort": self.effort}
        if self.fallbacks:
            extra_body["fallbacks"] = "default"
            extra_headers["anthropic-beta"] = "server-side-fallback-2026-07-01"
        if extra_body:
            kwargs["extra_body"] = extra_body
        if extra_headers:
            kwargs["extra_headers"] = extra_headers

        t0 = time.monotonic()
        try:
            msg = self._call(client, kwargs, timeout_s)
        except ProviderError as e:
            if e.kind == "bad_request" and self.fallbacks:
                # The fallback parameter may be unsupported on this account/platform: disable it and retry once.
                self.fallbacks = False
                retry_kwargs = {k: v for k, v in kwargs.items() if k not in ("extra_headers", "extra_body")}
                eb = {k: v for k, v in kwargs.get("extra_body", {}).items() if k != "fallbacks"}
                if eb:
                    retry_kwargs["extra_body"] = eb
                msg = self._call(client, retry_kwargs, timeout_s)
            else:
                raise
        latency = int((time.monotonic() - t0) * 1000)

        usage = getattr(msg, "usage", None)
        reported = usage is not None and all(isinstance(getattr(usage, f, None), int | float) for f in ("input_tokens", "output_tokens"))
        tin = (int(usage.input_tokens or 0) + int(getattr(usage, "cache_creation_input_tokens", 0) or 0) + int(getattr(usage, "cache_read_input_tokens", 0) or 0)) if reported else None
        tout = int(usage.output_tokens or 0) if reported else None  # None = unreported

        def billed() -> dict[str, Any]:
            return {"input_tokens": tin, "output_tokens": tout, "cost_usd": cost_usd(self.model, tin, tout) if reported else None}

        if getattr(msg, "stop_reason", None) == "refusal":
            raise ProviderError("refusal", "model declined the request", retryable=False, billed=billed())
        blocks = getattr(msg, "content", None)
        if not isinstance(blocks, list | tuple):
            raise ProviderError("bad_response", "anthropic returned an unusable response (no content)", retryable=False, billed=billed())
        text = "".join(b.text for b in blocks if getattr(b, "type", None) == "text" and isinstance(getattr(b, "text", None), str))
        if getattr(msg, "stop_reason", None) == "max_tokens" and not text.strip():
            raise ProviderError("server", "output truncated before any text was produced", retryable=False, billed=billed())
        if not text.strip():
            raise ProviderError("bad_response", "anthropic returned an unusable response (empty content)", retryable=False, billed=billed())
        return LLMResponse(
            text=text, provider=self.name, model=getattr(msg, "model", None) or self.model,
            input_tokens=tin, output_tokens=tout, latency_ms=latency,
            cost_usd=cost_usd(self.model, tin, tout) if reported else None, usage_reported=reported,
            request_id=getattr(msg, "_request_id", None),
        )

    @staticmethod
    def _call(client: Any, kwargs: dict[str, Any], timeout_s: float) -> Any:
        import anthropic

        try:
            return client.with_options(timeout=timeout_s).messages.create(**kwargs)
        except Exception as e:
            mapped = map_sdk_error(anthropic, e)
            if mapped is None:
                raise
            raise mapped from e


def map_sdk_error(anthropic: Any, e: Exception) -> ProviderError | None:
    """Anthropic SDK exception -> ProviderError with a fixed message (never the provider's text), or None if it is not an SDK error."""
    if isinstance(e, anthropic.APITimeoutError):  # before APIConnectionError, which it subclasses in the real SDK
        return ProviderError("timeout", "model request timed out", retryable=False)
    if isinstance(e, anthropic.RateLimitError):
        if "enforced_spend_limit_reached" in str(getattr(e, "body", "")):  # a spend cap, not a rate limit: retrying cannot help
            return ProviderError("quota", "provider spend limit reached", retryable=False)
        ra = None
        try:
            ra = float(e.response.headers.get("retry-after", ""))
        except (ValueError, AttributeError, TypeError):
            pass
        if ra is not None and not 0 <= ra <= 60:
            ra = None
        return ProviderError("rate_limit", "rate limited by provider", retryable=True, retry_after_s=ra)
    if isinstance(e, anthropic.AuthenticationError):
        return ProviderError("auth", "provider rejected credentials", retryable=False)
    if isinstance(e, anthropic.PermissionDeniedError):
        return ProviderError("auth", "provider denied permission", retryable=False)
    if isinstance(e, anthropic.BadRequestError):
        return ProviderError("bad_request", "provider rejected the request", retryable=False)
    if isinstance(e, anthropic.APIConnectionError):
        return ProviderError("connection", "could not reach provider", retryable=False)
    if isinstance(e, anthropic.APIStatusError):
        retry = e.status_code >= 500  # 5xx incl. 529 overloaded; other 4xx are not retried
        return ProviderError("server" if retry else "bad_request", f"provider error {e.status_code}", retryable=retry)
    return None


class OllamaProvider:
    """Local / customer-hosted model through the OpenAI-compatible chat endpoint (Ollama, vLLM, llama.cpp)."""

    name = "ollama"
    is_hosted = False

    def __init__(self, *, base_url: str | None = None, model: str | None = None, api_key: str | None = None, transport: httpx.BaseTransport | None = None, egress: EgressPolicy | None = None) -> None:
        self.egress = egress
        self.base_url = (base_url or os.getenv("TRIAGEPILOT_OLLAMA_URL") or "http://localhost:11434").rstrip("/")
        self.model = model or os.getenv("TRIAGEPILOT_OLLAMA_MODEL") or "llama3.1:8b"
        self._api_key = api_key if api_key is not None else os.getenv("TRIAGEPILOT_LOCAL_API_KEY")
        self._transport = transport

    def complete(self, req: LLMRequest, *, timeout_s: float) -> LLMResponse:
        if self.egress is not None:
            try:
                self.egress.check(self.base_url)
            except EgressDenied as e:
                raise ProviderError("blocked", str(e), retryable=False) from e
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": req.system}, {"role": "user", "content": req.prompt}],
            "stream": False,
            "max_tokens": req.max_tokens,
        }
        if req.json_output:
            body["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        t0 = time.monotonic()
        try:
            with httpx.Client(timeout=timeout_s, transport=self._transport) as c:
                r = c.post(f"{self.base_url}/v1/chat/completions", json=body, headers=headers)
        except httpx.TimeoutException as e:
            raise ProviderError("timeout", "local model request timed out", retryable=True) from e
        except httpx.HTTPError as e:
            raise ProviderError("connection", "could not reach local model endpoint", retryable=True) from e
        if r.status_code == 429 or r.status_code >= 500:
            raise ProviderError("server", f"local model error {r.status_code}", retryable=True)
        if r.status_code >= 400:
            raise ProviderError("bad_request", f"local model rejected request ({r.status_code})", retryable=False)
        try:
            data = r.json()
            text = data["choices"][0]["message"]["content"] or ""
        except (ValueError, KeyError, IndexError, TypeError) as e:
            raise ProviderError("server", "malformed local model response", retryable=True) from e
        u = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        reported = isinstance(u.get("prompt_tokens"), int | float) and isinstance(u.get("completion_tokens"), int | float)
        return LLMResponse(
            text=text, provider=self.name, model=data.get("model") or self.model,
            input_tokens=int(u["prompt_tokens"]) if reported else None, output_tokens=int(u["completion_tokens"]) if reported else None,
            usage_reported=reported,
            latency_ms=int((time.monotonic() - t0) * 1000), cost_usd=0.0,
        )
