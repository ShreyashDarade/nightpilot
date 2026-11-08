"""Scripted fake provider servers for the contract tests and the cross-provider eval gate. No network, no keys.

Response bodies follow each provider's DOCUMENTED shape (verified against the official docs on 2026-10-28; see
triagepilot.model_gateway.registry.UNCONFIRMED for what the docs did not pin down). They are not recordings of live traffic: a live
smoke test (tests/ai/model_gateway/test_live_anthropic.py, TRIAGEPILOT_LIVE_PROVIDER) is what checks the real services.

Error bodies deliberately ECHO the API key where real providers have been seen to (OpenAI's 401 message quotes the key), so any
code path that forwards provider text would leak it and fail the tests.

Behaviours, consumed in order from `script` (then "ok"):
  ok  auth  quota  rate_limit  rate_limit_retry_after  server  overloaded  html_504  bad_request
  malformed  empty  null_content  truncated  refusal  timeout  connect_timeout  connect_error
  no_usage  partial_usage   (a valid 200 whose `usage` block is missing, or lacks completion_tokens)
"""

from __future__ import annotations

import json
import sys
import types
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

import httpx

Answer = Callable[[str, str], str]  # (system, prompt) -> model text


def default_answer(system: str, prompt: str) -> str:
    return '{"ok": true}'


@dataclass
class Recorded:
    method: str
    url: str
    headers: dict[str, str]
    text: str
    timeout: dict[str, float | None] = field(default_factory=dict)  # connect/read/write/pool as set on the request

    @property
    def json(self) -> dict[str, Any]:
        return json.loads(self.text) if self.text else {}


# ---------------------------------------------------------------- documented response shapes


def ok_body(provider: str, text: str | None, *, model: str, tin: int = 1200, tout: int = 300, finish: str = "stop") -> dict[str, Any]:
    if provider == "openai":
        return {
            "id": "chatcmpl-9f2c1d", "object": "chat.completion", "created": 1761600000, "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text, "refusal": None}, "finish_reason": finish}],
            "usage": {"prompt_tokens": tin, "completion_tokens": tout, "total_tokens": tin + tout,
                      "prompt_tokens_details": {"cached_tokens": 0, "audio_tokens": 0},
                      "completion_tokens_details": {"reasoning_tokens": 0, "audio_tokens": 0, "accepted_prediction_tokens": 0, "rejected_prediction_tokens": 0}},
        }
    if provider == "mistral":
        return {
            "id": "cmpl-e5cc70bb28c444948073e77776eb30ef", "object": "chat.completion", "model": model, "created": 1761600000,
            "choices": [{"index": 0, "message": {"role": "assistant", "tool_calls": None, "content": text}, "finish_reason": finish}],
            "usage": {"prompt_tokens": tin, "completion_tokens": tout, "total_tokens": tin + tout},
        }
    if provider == "moonshot":
        return {
            "id": "cmpl-04ea926191a14749b7f2c7a48a68abc6", "object": "chat.completion", "created": 1761600000, "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": text, "reasoning_content": "(thinking trace)"}, "finish_reason": finish}],
            "usage": {"prompt_tokens": tin, "completion_tokens": tout, "total_tokens": tin + tout, "prompt_tokens_details": {"cached_tokens": 0}},
        }
    raise ValueError(provider)


def error_response(provider: str, kind: str, *, key: str) -> tuple[int, dict[str, str], Any]:
    """(status, headers, body) for an error behaviour. `body` may be a dict (JSON) or a str (raw)."""
    if kind == "html_504":
        return 504, {"content-type": "text/html"}, "<html><body><h1>504 Gateway Time-out</h1></body></html>"
    if provider == "openai":
        table = {
            "auth": (401, {}, {"error": {"message": f"Incorrect API key provided: {key}. You can find your API key at https://platform.openai.com/account/api-keys.", "type": "invalid_request_error", "param": None, "code": "invalid_api_key"}}),
            "rate_limit": (429, {}, {"error": {"message": "Rate limit reached for requests", "type": "rate_limit_error", "param": None, "code": None}}),
            "rate_limit_retry_after": (429, {"retry-after": "2"}, {"error": {"message": "Rate limit reached for requests", "type": "rate_limit_error", "param": None, "code": None}}),
            "quota": (429, {}, {"error": {"message": "You exceeded your current quota", "type": "insufficient_quota", "param": None, "code": "insufficient_quota"}}),
            "server": (500, {}, {"error": {"message": "The server had an error while processing your request", "type": "server_error", "param": None, "code": None}}),
            "overloaded": (503, {"retry-after": "1"}, {"error": {"message": "That model is currently overloaded", "type": "service_unavailable_error", "param": None, "code": "server_is_overloaded"}}),
            "bad_request": (400, {}, {"error": {"message": f"Unsupported value: 'reasoning_effort' does not support 'low' with this model. key={key}", "type": "invalid_request_error", "param": "reasoning_effort", "code": "unsupported_value"}}),
        }
    elif provider == "mistral":
        table = {
            "auth": (401, {}, {"object": "error", "message": f"Unauthorized: invalid key {key}", "type": "authentication_error", "param": None, "code": "invalid_api_key"}),
            "rate_limit": (429, {}, {"object": "error", "message": "Rate limit exceeded", "type": "rate_limit_error", "param": None, "code": "rate_limit_exceeded"}),
            "rate_limit_retry_after": (429, {"retry-after": "2"}, {"object": "error", "message": "Rate limit exceeded", "type": "rate_limit_error", "param": None, "code": "rate_limit_exceeded"}),
            "quota": (429, {}, {"object": "error", "message": "Spending limit reached", "type": "rate_limit_error", "param": None, "code": "spending_limit"}),
            "server": (500, {}, {"object": "error", "message": "Internal server error", "type": "server_error", "param": None, "code": "internal_error"}),
            "overloaded": (503, {}, {"object": "error", "message": "Service unavailable", "type": "server_error", "param": None, "code": "unavailable"}),
            # FastAPI-style validation error (OpenAPI 422), a different shape from every other error
            "bad_request": (422, {}, {"detail": [{"loc": ["body", "max_completion_tokens"], "msg": f"Extra inputs are not permitted (key={key})", "type": "extra_forbidden", "input": 2048}]}),
        }
    elif provider == "moonshot":
        table = {
            "auth": (401, {}, {"error": {"type": "invalid_authentication_error", "message": f"Invalid Authentication: {key}"}}),
            "rate_limit": (429, {}, {"error": {"type": "rate_limit_reached_error", "message": "Your account is request-limited"}}),
            "rate_limit_retry_after": (429, {"retry-after": "2"}, {"error": {"type": "engine_overloaded_error", "message": "The engine is currently overloaded"}}),
            "quota": (429, {}, {"error": {"type": "exceeded_current_quota_error", "message": "Your account balance is insufficient"}}),
            "server": (500, {}, {"error": {"type": "server_error", "message": "Internal error"}}),
            "overloaded": (503, {}, {"error": {"type": "server_unavailable", "message": "Service unavailable"}}),
            "bad_request": (400, {}, {"error": {"type": "invalid_request_error", "message": f"invalid temperature: only 1 is allowed for this model, key={key}"}}),
        }
    else:
        raise ValueError(provider)
    return table[kind]


def models_body(provider: str) -> dict[str, Any]:
    if provider == "openai":
        rows = ["gpt-6.1-sol", "gpt-6-luna", "gpt-6-astra", "gpt-4o-2024-08-06", "text-embedding-3-small", "whisper-1", "dall-e-3", "gpt-4o-realtime-preview", "o3-mini", "tts-1"]
        return {"object": "list", "data": [{"id": i, "object": "model", "created": 1700000000, "owned_by": "openai"} for i in rows]}
    if provider == "mistral":
        def card(i: str, chat: bool, ctx: int = 262144) -> dict[str, Any]:
            return {"id": i, "object": "model", "created": 1700000000, "owned_by": "mistralai", "capabilities": {"completion_chat": chat, "function_calling": chat, "vision": False},
                    "name": i, "description": "", "max_context_length": ctx, "aliases": [], "deprecation": None, "type": "base"}
        return {"object": "list", "data": [card("ministral-8b-latest", True), card("mistral-medium-3-5", True), card("mistral-small-latest", True), card("mistral-embed", False, 8192), card("codestral-latest", True, 131072)]}
    if provider == "moonshot":
        return {"object": "list", "data": [
            {"id": "kimi-k3.1-pro", "object": "model", "created": 1700000000, "owned_by": "moonshot", "context_length": 1048576, "supports_image_in": True, "supports_video_in": False, "supports_reasoning": True},
            {"id": "kimi-k3.1-pro-highspeed", "object": "model", "created": 1700000000, "owned_by": "moonshot", "context_length": 1048576, "supports_image_in": True, "supports_video_in": False, "supports_reasoning": True},
            {"id": "kimi-k2.6", "object": "model", "created": 1700000000, "owned_by": "moonshot", "context_length": 262144, "supports_image_in": True, "supports_video_in": False, "supports_reasoning": True},
        ]}
    raise ValueError(provider)


# ---------------------------------------------------------------- an OpenAI-compatible fake server (OpenAI, Mistral, Moonshot)


class FakeProvider:
    """An httpx.MockTransport that answers like `provider`. `.requests` records every request (including the Authorization header)."""

    def __init__(self, provider: str, *, answer: Answer = default_answer, script: list[str] | None = None, model: str | None = None, key: str = "sk-test-KEY-123456789abcdef") -> None:
        self.provider, self.answer, self.script, self.key = provider, answer, list(script or []), key
        self.model = model
        self.requests: list[Recorded] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        rec = Recorded(request.method, str(request.url), dict(request.headers), request.content.decode() if request.content else "", dict(request.extensions.get("timeout", {})))
        self.requests.append(rec)
        if request.method == "GET":
            behaviour = self.script.pop(0) if self.script else "ok"
            if behaviour == "ok":
                return httpx.Response(200, json=models_body(self.provider))
            if behaviour == "malformed":
                return httpx.Response(200, content=b'{"object": "list", "data": [{"id": "gp')
            return self._failure(behaviour, request)
        behaviour = self.script.pop(0) if self.script else "ok"
        body = rec.json
        if behaviour == "ok":
            msgs = body.get("messages", [{}, {}])
            text = self.answer(str(msgs[0].get("content", "")), str(msgs[-1].get("content", "")))
            return httpx.Response(200, json=ok_body(self.provider, text, model=self.model or body.get("model", "m")))
        if behaviour in ("no_usage", "partial_usage"):
            msgs = body.get("messages", [{}, {}])
            full = ok_body(self.provider, self.answer(str(msgs[0].get("content", "")), str(msgs[-1].get("content", ""))), model=self.model or body.get("model", "m"))
            if behaviour == "no_usage":
                full.pop("usage")
            else:
                full["usage"] = {"prompt_tokens": 1200}  # completion_tokens missing
            return httpx.Response(200, json=full)
        if behaviour == "malformed":
            return httpx.Response(200, content=b'{"id": "x", "choices": [{"message": {"content": "tru')
        if behaviour == "empty":
            return httpx.Response(200, json={"id": "x", "object": "chat.completion", "choices": []})
        if behaviour == "null_content":
            return httpx.Response(200, json=ok_body(self.provider, None, model=body.get("model", "m")))
        if behaviour == "truncated":
            return httpx.Response(200, json=ok_body(self.provider, "", model=body.get("model", "m"), finish="length"))
        if behaviour == "refusal":
            return httpx.Response(200, json=ok_body(self.provider, "", model=body.get("model", "m"), finish="content_filter"))
        return self._failure(behaviour, request)

    def _failure(self, behaviour: str, request: httpx.Request) -> httpx.Response:
        if behaviour == "timeout":
            raise httpx.ReadTimeout("timed out", request=request)
        if behaviour == "connect_error":
            raise httpx.ConnectError("connection refused", request=request)
        if behaviour == "connect_timeout":
            raise httpx.ConnectTimeout("connect timed out", request=request)
        status, headers, body = error_response(self.provider, behaviour, key=self.key)
        if isinstance(body, str):
            return httpx.Response(status, content=body.encode(), headers=headers)
        return httpx.Response(status, json=body, headers=headers)


# ---------------------------------------------------------------- a stub Anthropic SDK (the real SDK is optional and never called)


class _SdkError(Exception):
    def __init__(self, message: str = "x", status_code: int = 500, response: Any = None, body: Any = None) -> None:
        super().__init__(message)
        self.message, self.status_code, self.response, self.body = message, status_code, response, body


def _stub_sdk() -> types.ModuleType:
    m = types.ModuleType("anthropic")
    for name in ("APIConnectionError", "APIStatusError"):
        setattr(m, name, type(name, (_SdkError,), {}))
    m.APITimeoutError = type("APITimeoutError", (m.APIConnectionError,), {})  # a subclass of APIConnectionError, as in the real SDK
    for name in ("RateLimitError", "AuthenticationError", "PermissionDeniedError", "BadRequestError"):
        setattr(m, name, type(name, (m.APIStatusError,), {}))
    return m


class FakeAnthropic:
    """Stands in for `anthropic.Anthropic`: `.with_options(timeout=).messages.create(**kw)` and `.models.list()`."""

    def __init__(self, sdk: types.ModuleType, *, answer: Answer = default_answer, script: list[str] | None = None, key: str = "sk-ant-test-KEY-123456789abcdef") -> None:
        self.sdk, self.answer, self.script, self.key = sdk, answer, list(script or []), key
        self.calls: list[dict[str, Any]] = []
        self.timeouts: list[float] = []
        self.messages = self
        self.models = self

    def with_options(self, timeout: float) -> FakeAnthropic:
        self.timeouts.append(timeout)
        return self

    def _raise(self, behaviour: str) -> None:
        s = self.sdk
        resp = SimpleNamespace(headers={"retry-after": "2"} if behaviour == "rate_limit_retry_after" else {})
        if behaviour == "timeout":
            raise s.APITimeoutError("Request timed out.")
        if behaviour == "connect_error":
            raise s.APIConnectionError("Connection error.")
        if behaviour == "auth":
            raise s.AuthenticationError(f"invalid x-api-key {self.key}", status_code=401, response=resp, body={"type": "error", "error": {"type": "authentication_error", "message": f"invalid x-api-key {self.key}"}})
        if behaviour in ("rate_limit", "rate_limit_retry_after"):
            raise s.RateLimitError("rate limited", status_code=429, response=resp, body={"type": "error", "error": {"type": "rate_limit_error", "message": "rate limited"}})
        if behaviour == "quota":
            raise s.RateLimitError("spend", status_code=429, response=resp, body={"type": "error", "error": {"type": "rate_limit_error", "details": {"error_code": "enforced_spend_limit_reached"}}})
        if behaviour == "server":
            raise s.APIStatusError("api_error", status_code=500, response=resp)
        if behaviour == "overloaded":
            raise s.APIStatusError("overloaded_error", status_code=529, response=resp)
        if behaviour == "html_504":
            raise s.APIStatusError("<html>504</html>", status_code=504, response=resp)
        if behaviour == "bad_request":
            raise s.BadRequestError(f"invalid_request_error {self.key}", status_code=400, response=resp)

    def create(self, **kw: Any) -> Any:
        self.calls.append(kw)
        behaviour = self.script.pop(0) if self.script else "ok"
        usage = SimpleNamespace(input_tokens=1200, output_tokens=300, cache_creation_input_tokens=0, cache_read_input_tokens=0)
        def msg(text: str, stop: str = "end_turn") -> Any:
            return SimpleNamespace(content=[SimpleNamespace(type="text", text=text)], stop_reason=stop, model=kw.get("model", "m"), usage=usage, _request_id="req_011CSHoEeqs5C35K")
        if behaviour == "ok":
            return msg(self.answer(str(kw.get("system", "")), str(kw["messages"][-1]["content"])))
        if behaviour in ("no_usage", "partial_usage"):
            m = msg(self.answer(str(kw.get("system", "")), str(kw["messages"][-1]["content"])))
            m.usage = None if behaviour == "no_usage" else SimpleNamespace(input_tokens=1200)
            return m
        if behaviour == "malformed":
            return SimpleNamespace(content=None, stop_reason="end_turn", model="m", usage=usage)  # a body the SDK parsed oddly
        if behaviour in ("empty", "null_content"):
            return SimpleNamespace(content=[], stop_reason="end_turn", model=kw.get("model", "m"), usage=usage)
        if behaviour == "truncated":
            return SimpleNamespace(content=[], stop_reason="max_tokens", model=kw.get("model", "m"), usage=usage)
        if behaviour == "refusal":
            return msg("", "refusal")
        self._raise(behaviour)
        raise AssertionError(f"unknown behaviour {behaviour}")

    def list(self, **kw: Any) -> Any:
        behaviour = self.script.pop(0) if self.script else "ok"
        if behaviour == "malformed":
            return SimpleNamespace(data=None, has_more=False)
        if behaviour != "ok":
            self._raise(behaviour)
        rows = [("claude-opus-5-5", "Claude Opus 5.5", 1000000), ("claude-haiku-5-5", "Claude Haiku 5.5", 1000000), ("claude-sonnet-5-5", "Claude Sonnet 5.5", 1000000)]
        return SimpleNamespace(data=[SimpleNamespace(id=i, display_name=n, max_input_tokens=c, type="model") for i, n, c in rows], has_more=False)


@contextmanager
def stub_anthropic_sdk() -> Iterator[types.ModuleType]:
    """Install the stub SDK as `anthropic` for the duration, then restore whatever was there."""
    sdk = _stub_sdk()
    saved = sys.modules.get("anthropic")
    sys.modules["anthropic"] = sdk
    try:
        yield sdk
    finally:
        if saved is None:
            sys.modules.pop("anthropic", None)
        else:
            sys.modules["anthropic"] = saved


@dataclass
class Harness:
    """One fake per provider id, with the matching way to inject it into a per-run gateway."""

    provider: str
    fake: Any
    kwargs: dict[str, Any] = field(default_factory=dict)  # extra kwargs for build_run_gateway

    @property
    def requests(self) -> list[Recorded]:
        return getattr(self.fake, "requests", [])


def make_harness(provider: str, *, answer: Answer = default_answer, script: list[str] | None = None, sdk: types.ModuleType | None = None, pool: Any = None) -> Harness:
    if provider == "anthropic":
        assert sdk is not None, "wrap in stub_anthropic_sdk()"
        fake = FakeAnthropic(sdk, answer=answer, script=script)
        return Harness(provider, fake, {"anthropic_client": fake})
    from triagepilot.model_gateway import HttpPool

    fake = FakeProvider(provider, answer=answer, script=script)
    return Harness(provider, fake, {"pool": pool or HttpPool(transport=fake.transport)})
