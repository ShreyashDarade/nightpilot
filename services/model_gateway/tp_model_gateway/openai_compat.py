"""One adapter for the OpenAI-compatible chat APIs of OpenAI, Mistral and Moonshot (Kimi), driven by `ProviderSpec`.

The providers are NOT identical and the differences live in the spec, not in branches here:
  token cap field  OpenAI and Moonshot: `max_completion_tokens` (`max_tokens` is deprecated / rejected by o-series);
                   Mistral: `max_tokens` (its schema has additionalProperties:false and no `max_completion_tokens`)
  system role      OpenAI's current models take `developer`; the others `system`
  reasoning        reasoning tokens count against the cap, so a floor is applied; `reasoning_effort` is sent first and
                   dropped (once, remembered) if the provider answers 400 about it
  content          string, null (Moonshot) or a list of chunks (Mistral reasoning): only `text` chunks are read
  429              out-of-money codes are NOT retried; everything else is, with Retry-After when present
  JSON mode        `response_format: json_object`; Mistral and Moonshot require the prompt to ask for JSON, so it is ensured
Temperature is never sent (Moonshot fixes it per model; new OpenAI models restrict it; we do not need it).

Credentials: the key is a per-request header on a pooled client that carries no auth. Provider response bodies are parsed
for a status category and a short machine token only; their text is never copied into an exception, usage record or log.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any

import httpx

from .egress import EgressDenied, EgressPolicy
from .registry import ProviderSpec, price_for
from .runtime import HttpPool, default_pool
from .sanitize import machine_token
from .types import LLMRequest, LLMResponse, ProviderError

CONNECT_TIMEOUT_S = 5.0  # fail fast on an unreachable host; the read timeout is the per-purpose budget

_QUOTA_COMMON = frozenset({"insufficient_quota", "billing_error"})
_LIGHT_TASKS = frozenset({"plan", "rank"})
_dropped: set[tuple[str, str, str]] = set()  # (provider, model, param) the provider rejected: not sent again
_dropped_lock = threading.Lock()


def _body_fields(content: bytes | str) -> dict[str, Any]:
    """The error object's `type` / `code` / `param` and a lower-cased message, for DETECTION only (never stored or returned)."""
    try:
        data = json.loads(content)
    except (ValueError, TypeError):
        return {}
    if not isinstance(data, dict):
        return {}
    err = data.get("error") if isinstance(data.get("error"), dict) else data  # {error:{...}} (OpenAI, Moonshot) or flat (Mistral)
    return {
        "type": err.get("type") if isinstance(err.get("type"), str) else None,
        "code": err.get("code") if isinstance(err.get("code"), str) else None,
        "param": err.get("param") if isinstance(err.get("param"), str) else None,
        "message": str(err.get("message") or "").lower() if not isinstance(data.get("detail"), list) else "",
    }


def _retry_after(headers: httpx.Headers) -> float | None:
    try:
        v = float(headers.get("retry-after", ""))
    except ValueError:
        return None
    return v if 0 <= v <= 60 else None  # a bogus or huge value is ignored: the gateway's own backoff applies


def http_error(spec: ProviderSpec, status: int, headers: httpx.Headers, content: bytes, *, secrets: tuple[str | None, ...] = ()) -> ProviderError:
    """Map an HTTP error to a ProviderError with a FIXED message plus at most one machine token. Never includes provider text."""
    f = _body_fields(content)
    tok = machine_token(f.get("code"), *secrets) or machine_token(f.get("type"), *secrets)
    suffix = f" ({tok})" if tok else ""
    label = f"{spec.id} returned HTTP {status}{suffix}"
    quota = spec.quota_codes | _QUOTA_COMMON
    if status in (401, 403):
        return ProviderError("auth", label, retryable=False)
    if status == 402 or (status == 429 and (f.get("code") in quota or f.get("type") in quota)):
        return ProviderError("quota", label, retryable=False)
    if status == 429:
        return ProviderError("rate_limit", label, retryable=True, retry_after_s=_retry_after(headers))
    if status >= 500:
        return ProviderError("server", label, retryable=True, retry_after_s=_retry_after(headers))
    if status == 408:
        return ProviderError("timeout", label, retryable=False)
    return ProviderError("bad_request", label, retryable=False)


def transport_error(spec: ProviderSpec, e: Exception) -> ProviderError:
    """httpx failures carry URLs, never headers, but we still do not forward their text."""
    if isinstance(e, httpx.ConnectTimeout):  # the request never reached the provider: nothing was billed
        return ProviderError("connection", f"could not reach {spec.id}", retryable=False)
    if isinstance(e, httpx.TimeoutException):  # read/write/pool timeout: the provider may have generated (and billed) the answer
        return ProviderError("timeout", f"{spec.id} request timed out", retryable=False)
    return ProviderError("connection", f"could not reach {spec.id}", retryable=False)


def _chunks_to_text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # Mistral reasoning models: [{"type":"thinking",...},{"type":"text","text":"..."}]
        return "".join(c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str))
    return ""


class OpenAICompatProvider:
    """Chat completions against one OpenAI-compatible provider, for one tenant's key and one model."""

    is_hosted = True

    def __init__(
        self,
        spec: ProviderSpec,
        *,
        api_key: str | None,
        model: str,
        region: str | None = None,
        max_output_tokens: int | None = None,
        purpose: str | None = None,
        pool: HttpPool | None = None,
        egress: EgressPolicy | None = None,
        base_url: str | None = None,
    ) -> None:
        self.spec = spec
        self.name = spec.id
        self.model = model
        self.is_hosted = spec.hosted
        self.region = region
        self.max_output_tokens = max_output_tokens
        self.purpose = purpose
        self.egress = egress
        self._pool = pool or default_pool()
        self.host = spec.host(region)
        self.base_url = (base_url or f"https://{self.host}").rstrip("/")
        self.__key = api_key or ""

    def __repr__(self) -> str:  # never reveals the key, even in a failing assertion or a log of the object
        return f"<{type(self).__name__} {self.name} model={self.model} host={self.host}>"

    # ---- request

    def _is_reasoning(self) -> bool:
        return any(self.model.startswith(p) for p in self.spec.reasoning_models)

    def _body(self, req: LLMRequest, optional: bool) -> dict[str, Any]:
        spec = self.spec
        system, prompt = req.system, req.prompt
        if req.json_output and spec.json_mode and "json" not in (system + " " + prompt).lower():
            system = system + "\n\nRespond with a single JSON object."  # Mistral/Moonshot require the prompt to ask for JSON
        cap = req.max_tokens
        if self._is_reasoning():
            cap = max(cap, spec.reasoning_floor)  # hidden reasoning tokens count against the cap
        if self.max_output_tokens:
            cap = min(cap, self.max_output_tokens)
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": spec.system_role_for(self.model) if self._uses_developer_role() else "system", "content": system}, {"role": "user", "content": prompt}],
            spec.token_param: cap,
        }
        if req.json_output and spec.json_mode:
            body["response_format"] = {"type": "json_object"}
        if optional and self._is_reasoning():
            # Planning and ranking are small decisions: minimal reasoning keeps them to a couple of seconds. Synthesis and
            # narration use the purpose's effort.
            effort = "low" if req.task in _LIGHT_TASKS else spec.efforts.get(self.purpose or "")
            if effort and "reasoning_effort" in spec.optional_params and (spec.id, self.model, "reasoning_effort") not in _dropped:
                body["reasoning_effort"] = effort
        return body

    def _uses_developer_role(self) -> bool:
        return self.spec.system_role == "developer" and self._is_reasoning()

    def _post(self, body: dict[str, Any], timeout_s: float) -> httpx.Response:
        url = f"{self.base_url}{self.spec.chat_path}"
        if self.egress is not None:
            try:
                self.egress.check(url)
            except EgressDenied as e:
                raise ProviderError("blocked", str(e), retryable=False) from e
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.__key:
            headers["Authorization"] = f"Bearer {self.__key}"
        timeout = httpx.Timeout(timeout_s, connect=min(CONNECT_TIMEOUT_S, timeout_s))
        try:
            return self._pool.client(self.host).post(url, content=json.dumps(body), headers=headers, timeout=timeout)
        except httpx.HTTPError as e:
            raise transport_error(self.spec, e) from None

    def complete(self, req: LLMRequest, *, timeout_s: float) -> LLMResponse:
        t0 = time.monotonic()
        body = self._body(req, optional=True)
        r = self._post(body, timeout_s)
        if r.status_code == 400 and "reasoning_effort" in body:
            f = _body_fields(r.content)
            if "reasoning_effort" in (f.get("param") or "") or "reasoning_effort" in (f.get("message") or "") or "reasoning" in (f.get("message") or ""):
                with _dropped_lock:
                    _dropped.add((self.spec.id, self.model, "reasoning_effort"))
                remaining = max(1.0, timeout_s - (time.monotonic() - t0))
                r = self._post(self._body(req, optional=False), remaining)
        if r.status_code >= 400:
            raise http_error(self.spec, r.status_code, r.headers, r.content, secrets=(self.__key,))
        return self._parse(r, int((time.monotonic() - t0) * 1000))

    # ---- response

    def _parse(self, r: httpx.Response, latency_ms: int) -> LLMResponse:
        try:
            data = r.json()
            choice = data["choices"][0]
            message = choice.get("message") or {}
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            data, choice, message = None, {}, {}
            tokens = None  # the body could not be read, so what was billed is unknown
        else:
            tokens = _usage_tokens(data)
        price = price_for(self.name, self.model)

        def billed() -> dict[str, Any]:
            tin, tout = tokens if tokens else (None, None)  # None = the provider did not report: unknown, never 0
            return {"input_tokens": tin, "output_tokens": tout, "cost_usd": (price.cost(tin, tout) if price and tokens else None)}

        def bad(why: str, kind: str = "bad_response") -> ProviderError:
            msg = f"{self.name} declined the request" if kind == "refusal" else f"{self.name} returned an unusable response ({why})"
            return ProviderError(kind, msg, retryable=False, billed=billed())  # type: ignore[arg-type]

        if data is None:
            raise bad("malformed JSON")
        finish = choice.get("finish_reason")
        if finish == "content_filter" or (isinstance(message.get("refusal"), str) and message["refusal"]):
            raise bad("", "refusal")
        text = _chunks_to_text(message.get("content"))
        if not text.strip():
            raise bad("truncated before any text" if finish in ("length", "model_length") else "empty content")
        if finish in ("error", "model_length"):
            raise bad(f"finish_reason={finish}")
        model = data.get("model") if isinstance(data.get("model"), str) and machine_token(data.get("model")) else self.model
        tin, tout = tokens if tokens else (None, None)
        return LLMResponse(
            text=text, provider=self.name, model=model, input_tokens=tin, output_tokens=tout, latency_ms=latency_ms,
            # no usable usage block -> the tokens are unknown, so the cost is unknown: never a priced 0.0
            cost_usd=price.cost(tin, tout) if price and tokens else None, usage_reported=tokens is not None,
            request_id=machine_token(r.headers.get("x-request-id")),
        )


def _usage_tokens(data: Any) -> tuple[int, int] | None:
    """(prompt, completion) tokens if the response reports both as non-negative numbers, else None (not reported)."""
    u = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(u, dict):
        return None
    vals = [u.get("prompt_tokens"), u.get("completion_tokens")]
    if not all(isinstance(v, int | float) and not isinstance(v, bool) and v >= 0 for v in vals):
        return None
    return int(vals[0]), int(vals[1])


def _int(v: Any) -> int:
    return int(v) if isinstance(v, int | float) and not isinstance(v, bool) and v >= 0 else 0
