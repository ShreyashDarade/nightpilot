"""Model gateway: policy routing, redaction before hosted calls, bounded retries with backoff,
circuit breaker, degraded flag, and token/cost metering (spec 6.5, 8.3, 17.2).
"""

from __future__ import annotations

import os
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from triagepilot_schemas import ModelUsage

from .deterministic import DeterministicProvider
from .egress import EgressPolicy, policy_from_env
from .providers import AnthropicProvider, OllamaProvider
from .safety import RedactionReport, redact
from .types import LLMRequest, LLMResponse, PolicyBlocked, Provider, ProviderError

# model_policy values carried in RunContext
POLICY_DETERMINISTIC = "deterministic"
POLICY_LOCAL_ONLY = "local_only"
POLICY_HOSTED_DEFAULT = "hosted_default"


@dataclass
class GatewayResult:
    response: LLMResponse
    usage: ModelUsage
    degraded: bool
    provider: str
    attempts: int
    errors: list[str] = field(default_factory=list)  # sanitized, e.g. "anthropic:timeout"
    redactions: dict[str, int] = field(default_factory=dict)  # kind -> count, for the security audit event
    skipped: list[str] = field(default_factory=list)  # providers not tried because of policy/breaker


class ModelGateway:
    def __init__(
        self,
        providers: dict[str, Provider],
        *,
        primary: str = "deterministic",
        max_retries: int = 2,
        base_delay_s: float = 0.5,
        max_delay_s: float = 8.0,
        breaker_threshold: int = 3,
        breaker_cooldown_s: float = 30.0,
        redact_emails: bool = True,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if "deterministic" not in providers:
            providers = {**providers, "deterministic": DeterministicProvider()}
        self.providers = providers
        self.primary = primary if primary in providers else "deterministic"
        self.max_retries = max_retries
        self.base_delay_s = base_delay_s
        self.max_delay_s = max_delay_s
        self.breaker_threshold = breaker_threshold
        self.breaker_cooldown_s = breaker_cooldown_s
        self.redact_emails = redact_emails
        self._sleep = sleep
        self._clock = clock
        self.egress: EgressPolicy = EgressPolicy()
        self._fails: dict[str, int] = {}
        self._open_until: dict[str, float] = {}

    # ---- routing

    def candidates(self, policy: str) -> tuple[list[Provider], list[str]]:
        """Ordered provider chain for a model policy, plus the names skipped by policy."""
        skipped: list[str] = []
        if policy == POLICY_DETERMINISTIC:
            return [self.providers["deterministic"]], skipped
        chain: list[Provider] = []
        order = [self.primary] + [n for n in ("anthropic", "ollama") if n != self.primary]
        for name in order:
            p = self.providers.get(name)
            if p is None or name == "deterministic":
                continue
            if p.is_hosted and policy == POLICY_LOCAL_ONLY:
                skipped.append(f"{name}:blocked_by_local_only")
                continue
            if p.is_hosted and name != self.primary:
                continue  # a hosted provider is used only when it is the configured primary
            chain.append(p)
        chain.append(self.providers["deterministic"])
        return chain, skipped

    def is_ai_available(self, policy: str) -> bool:
        chain, _ = self.candidates(policy)
        return any(p.name != "deterministic" for p in chain)

    # ---- call

    def complete(self, req: LLMRequest, *, policy: str, deadline: float | None = None) -> GatewayResult:
        """Run `req` through the provider chain. `deadline` is an absolute value of this gateway's clock."""
        chain, skipped = self.candidates(policy)
        errors: list[str] = []
        attempts = 0
        redactions = RedactionReport()
        # A real model was expected (configured primary) but is unusable -> deterministic fallback counts as degraded.
        first_real = chain[0].name != "deterministic" or bool(skipped)

        for provider in chain:
            if self._breaker_open(provider.name):
                errors.append(f"{provider.name}:circuit_open")
                continue
            send = req
            if provider.is_hosted:
                send, rep = self._redact_request(req)
                redactions.merge(rep)
            for attempt in range(self.max_retries + 1):
                remaining = None if deadline is None else deadline - self._clock()
                if remaining is not None and remaining <= 0.5:
                    errors.append(f"{provider.name}:deadline")
                    break
                attempts += 1
                try:
                    resp = provider.complete(send, timeout_s=remaining if remaining is not None else 60.0)
                except ProviderError as e:
                    errors.append(f"{provider.name}:{e.kind}")
                    self._record_failure(provider.name)
                    if not e.retryable or attempt >= self.max_retries:
                        break
                    delay = e.retry_after_s if e.retry_after_s is not None else min(
                        self.max_delay_s, self.base_delay_s * (2**attempt) + random.uniform(0, 0.25)
                    )
                    if deadline is not None and self._clock() + delay >= deadline:
                        errors.append(f"{provider.name}:deadline")
                        break
                    self._sleep(min(delay, self.max_delay_s))
                    continue
                self._fails[provider.name] = 0
                degraded = provider.name == "deterministic" and first_real and policy != POLICY_DETERMINISTIC
                usage = ModelUsage(
                    provider=resp.provider, model=resp.model, input_tokens=resp.input_tokens,
                    output_tokens=resp.output_tokens, cost_usd=resp.cost_usd, latency_ms=resp.latency_ms,
                    degraded=degraded,
                )
                return GatewayResult(
                    response=resp, usage=usage, degraded=degraded, provider=provider.name, attempts=attempts,
                    errors=errors, redactions=dict(redactions.counts), skipped=skipped,
                )
        # Only reachable if even the deterministic provider failed (e.g. out of time): controlled failure.
        raise ProviderError("unavailable", "no model provider could serve the request: " + ", ".join(errors), retryable=False)

    def require_ai(self, policy: str) -> None:
        if policy != POLICY_DETERMINISTIC and not self.is_ai_available(policy) and policy == POLICY_LOCAL_ONLY:
            raise PolicyBlocked("local_only policy but no local model is configured")

    # ---- internals

    def _redact_request(self, req: LLMRequest) -> tuple[LLMRequest, RedactionReport]:
        total = RedactionReport()
        system, r1 = redact(req.system, redact_emails=self.redact_emails)
        prompt, r2 = redact(req.prompt, redact_emails=self.redact_emails)
        total.merge(r1)
        total.merge(r2)
        return LLMRequest(task=req.task, system=system, prompt=prompt, payload={}, max_tokens=req.max_tokens, json_output=req.json_output), total

    def _breaker_open(self, name: str) -> bool:
        until = self._open_until.get(name)
        if until is None:
            return False
        if self._clock() >= until:
            del self._open_until[name]
            self._fails[name] = 0
            return False
        return True

    def _record_failure(self, name: str) -> None:
        if name == "deterministic":
            return
        self._fails[name] = self._fails.get(name, 0) + 1
        if self._fails[name] >= self.breaker_threshold:
            self._open_until[name] = self._clock() + self.breaker_cooldown_s


def build_gateway_from_env(env: dict[str, str] | None = None, **kwargs: Any) -> ModelGateway:
    """TRIAGEPILOT_MODEL_PROVIDER = auto (default) | deterministic | anthropic | ollama.

    auto: Anthropic if ANTHROPIC_API_KEY is set, else Ollama if TRIAGEPILOT_OLLAMA_URL is set, else deterministic.
    """
    e = env if env is not None else dict(os.environ)
    choice = (e.get("TRIAGEPILOT_MODEL_PROVIDER") or "auto").lower()
    egress = policy_from_env(e)
    providers: dict[str, Provider] = {"deterministic": DeterministicProvider()}
    if e.get("ANTHROPIC_API_KEY"):
        providers["anthropic"] = AnthropicProvider(
            api_key=e["ANTHROPIC_API_KEY"], egress=egress, base_url=e.get("ANTHROPIC_BASE_URL") or None
        )
    if e.get("TRIAGEPILOT_OLLAMA_URL"):
        providers["ollama"] = OllamaProvider(base_url=e["TRIAGEPILOT_OLLAMA_URL"], egress=egress)
    if choice == "auto":
        choice = "anthropic" if "anthropic" in providers else "ollama" if "ollama" in providers else "deterministic"
    if choice == "anthropic" and "anthropic" not in providers:
        choice = "deterministic"  # no key: stay on the no-LLM path
    if choice == "ollama" and "ollama" not in providers:
        providers["ollama"] = OllamaProvider(egress=egress)  # default localhost URL; must be allow-listed to be used
    gw = ModelGateway(providers, primary=choice, **kwargs)
    gw.egress = egress
    return gw
