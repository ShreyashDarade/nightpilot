"""Model gateway: policy routing, redaction before hosted calls, bounded retries with backoff,
circuit breaker, degraded flag, and token/cost metering (spec 6.5, 8.3, 17.2).
"""

from __future__ import annotations

import logging
import os
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from triagepilot_schemas import ModelUsage

from .deterministic import DeterministicProvider
from .egress import EgressPolicy, policy_from_env, provider_choice
from .providers import AnthropicProvider, OllamaProvider
from .pseudonym import Pseudonymizer
from .runtime import BreakerRegistry
from .safety import RedactionReport, redact
from .types import (
    CallCancelled,
    LLMRequest,
    LLMResponse,
    PolicyBlocked,
    Provider,
    ProviderError,
    RunSelection,
)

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
    errors: list[str] = field(default_factory=list)  # sanitized categories, e.g. "anthropic:timeout" (never provider text)
    redactions: dict[str, int] = field(default_factory=dict)  # kind -> count, for the security audit event
    skipped: list[str] = field(default_factory=list)  # providers not tried because of policy/breaker
    # Failed hosted attempts that may still have cost money (a timeout, an unusable 200): one row each, cost None when unknown.
    # Callers must append these to the run's usage next to `usage`, or those calls would not be metered at all.
    failed_usage: list[ModelUsage] = field(default_factory=list)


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
        call_timeout_s: float | None = None,
        allow_deterministic_fallback: bool = True,
        breakers: BreakerRegistry | None = None,
        breaker_scope: str = "",
        redact_hosted: bool = True,
        pseudonymize: bool = True,
        selection: RunSelection | None = None,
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
        self.resolution: dict[str, str] = {"requested": "(constructed directly)", "resolved": self.primary, "reason": "explicit providers"}
        self.call_timeout_s = call_timeout_s  # per-purpose cap on a single provider call (AIPurposeSetting.timeout_s)
        self.allow_deterministic_fallback = allow_deterministic_fallback
        self.redact_hosted = redact_hosted  # AISettings.redact_before_hosted (the structured payload is never sent regardless)
        self.pseudonymize = pseudonymize  # AISettings.pseudonymize_entities: typed tokens for entity values on every hosted call (default on)
        self.selection = selection  # set for per-run gateways (see byok.build_run_gateway)
        # Breakers are per (scope, provider). Per-run gateways pass a shared registry and the tenant id as scope.
        self._breakers = breakers or BreakerRegistry(threshold=breaker_threshold, cooldown_s=breaker_cooldown_s, clock=clock)
        self._scope = breaker_scope

    def describe(self) -> dict[str, Any]:
        """What this gateway will actually do, for logs and /v1/system/health. Never includes key material."""
        p = self.providers.get(self.primary)
        d: dict[str, Any] = {
            "provider": self.primary, "model": getattr(p, "model", None), "hosted": bool(getattr(p, "is_hosted", False)),
            "requested": self.resolution.get("requested"), "reason": self.resolution.get("reason"),
            "egress_hosts": self.egress.sorted_hosts(), "ai_available": self.is_ai_available(POLICY_HOSTED_DEFAULT),
        }
        if self.selection is None and self.primary != "deterministic":
            d["pseudonymize"] = self.pseudonymize
        if self.selection is not None:  # per-run gateway: what the run record and /system/health show
            s = self.selection
            d.update(pseudonymize=self.pseudonymize, purpose=s.purpose, settings_version=s.settings_version, region=s.region, timeout_s=s.timeout_s,
                     max_output_tokens=s.max_output_tokens, fallback_to_deterministic=s.fallback_to_deterministic)
        return d

    @property
    def run_policy(self) -> str:
        """The `RunContext.model_policy` for a run on this gateway."""
        if self.primary == "deterministic":
            return POLICY_DETERMINISTIC
        return POLICY_HOSTED_DEFAULT if getattr(self.providers[self.primary], "is_hosted", False) else POLICY_LOCAL_ONLY

    # ---- routing

    def candidates(self, policy: str) -> tuple[list[Provider], list[str]]:
        """Ordered provider chain for a model policy, plus the names skipped by policy."""
        skipped: list[str] = []
        if policy == POLICY_DETERMINISTIC:
            return [self.providers["deterministic"]], skipped
        chain: list[Provider] = []
        order = [self.primary] + [n for n in self.providers if n != self.primary]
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
        if self.allow_deterministic_fallback or not chain:
            chain.append(self.providers["deterministic"])
        return chain, skipped

    def is_ai_available(self, policy: str) -> bool:
        chain, _ = self.candidates(policy)
        return any(p.name != "deterministic" for p in chain)

    # ---- call

    def complete(self, req: LLMRequest, *, policy: str, deadline: float | None = None, is_cancelled: Callable[[], bool] | None = None) -> GatewayResult:
        """Run `req` through the provider chain. `deadline` is an absolute value of this gateway's clock.
        `is_cancelled` is polled before every provider, every attempt and during every backoff sleep: once it is true nothing further is sent to any provider
        (CallCancelled, carrying the usage of attempts that may already have been billed). A call already on the wire cannot be recalled; its answer is metered by the caller."""
        def check() -> None:
            if is_cancelled is not None and is_cancelled():
                c = CallCancelled()
                c.failed_usage = failed_usage
                raise c

        chain, skipped = self.candidates(policy)
        errors: list[str] = []
        attempts = 0
        failed_usage: list[ModelUsage] = []
        redactions = RedactionReport()
        # A real model was expected (configured primary) but is unusable -> deterministic fallback counts as degraded.
        first_real = chain[0].name != "deterministic" or bool(skipped)

        for provider in chain:
            check()
            if self._breaker_open(provider.name):
                errors.append(f"{provider.name}:circuit_open")
                continue
            send = req
            ps: Pseudonymizer | None = None
            if provider.is_hosted:
                send, rep = self._redact_request(req)
                redactions.merge(rep)
                if self.pseudonymize:  # a fresh mapping per call and per provider: it exists only until this call returns
                    ps = Pseudonymizer()
                    send = LLMRequest(task=send.task, system=send.system, prompt=ps.apply(send.prompt, req.entities), payload={}, max_tokens=send.max_tokens, json_output=send.json_output)
                    for kind, n in ps.counts.items():
                        redactions.counts[f"pseudonymised_{kind}"] = redactions.counts.get(f"pseudonymised_{kind}", 0) + n
            for attempt in range(self.max_retries + 1):
                check()
                remaining = None if deadline is None else deadline - self._clock()
                if remaining is not None and remaining <= 0.5:
                    errors.append(f"{provider.name}:deadline")
                    break
                attempts += 1
                started = self._clock()
                try:
                    budget = remaining if remaining is not None else 60.0
                    if self.call_timeout_s is not None and provider.name != "deterministic":
                        budget = min(budget, self.call_timeout_s)
                    try:
                        resp = provider.complete(send, timeout_s=budget)
                        if ps is not None:  # real values go back BEFORE anything verifies or stores the text
                            resp.text = ps.rehydrate(resp.text, json_mode=req.json_output)
                    except ProviderError:
                        raise
                    except Exception as exc:  # an adapter bug must degrade the run, not crash it; only the class name is kept
                        raise ProviderError("unavailable", f"{provider.name} adapter error ({type(exc).__name__})", retryable=False) from None
                except ProviderError as e:
                    errors.append(f"{provider.name}:{e.kind}")
                    row = self._failed_row(provider, e, int(max(self._clock() - started, 0) * 1000))
                    if row is not None:
                        failed_usage.append(row)
                    self._record_failure(provider.name)
                    if not e.retryable or attempt >= self.max_retries:
                        break
                    delay = e.retry_after_s if e.retry_after_s is not None else min(
                        self.max_delay_s, self.base_delay_s * (2**attempt) + random.uniform(0, 0.25)
                    )
                    if deadline is not None and self._clock() + delay >= deadline:
                        errors.append(f"{provider.name}:deadline")
                        break
                    wait = min(delay, self.max_delay_s)
                    if is_cancelled is None:
                        self._sleep(wait)
                    else:  # sliced so a cancel is noticed within a quarter second, not after the whole backoff
                        while wait > 0:
                            check()
                            step = min(wait, 0.25)
                            self._sleep(step)
                            wait -= step
                    continue
                self._breakers.success(self._scope, provider.name)
                degraded = provider.name == "deterministic" and first_real and policy != POLICY_DETERMINISTIC
                usage = ModelUsage(
                    provider=resp.provider, model=resp.model, input_tokens=resp.input_tokens,
                    output_tokens=resp.output_tokens, cost_usd=resp.cost_usd, latency_ms=resp.latency_ms,
                    degraded=degraded,
                )
                if degraded and errors:
                    usage = usage.model_copy(update={"reason": ", ".join(errors)[:200]})
                elif provider.name == "deterministic" and self.selection is not None and self.selection.reason:
                    usage = usage.model_copy(update={"reason": self.selection.reason})  # why this run did not use a hosted model
                elif not resp.usage_reported:
                    usage = usage.model_copy(update={"reason": "usage_not_reported"})  # the provider sent no token counts: cost is unknown, not 0
                return GatewayResult(
                    response=resp, usage=usage, degraded=degraded, provider=provider.name, attempts=attempts,
                    errors=errors, redactions=dict(redactions.counts), skipped=skipped, failed_usage=failed_usage,
                )
        # Only reachable if even the deterministic provider failed (e.g. out of time): controlled failure.
        err = ProviderError("unavailable", "no model provider could serve the request: " + ", ".join(errors), retryable=False)
        err.failed_usage = failed_usage  # hosted attempts that may have been billed are still metered by the caller
        raise err

    @staticmethod
    def _failed_row(provider: Provider, e: ProviderError, elapsed_ms: int) -> ModelUsage | None:
        """A usage row for a failed HOSTED attempt that may have cost money, else None (401, 429, connect failures bill nothing)."""
        if not getattr(provider, "is_hosted", False) or provider.name == "deterministic":
            return None
        if e.billed is not None:  # the provider answered (and billed) but the answer was unusable: tokens as reported, cost if priced
            b = e.billed
            return ModelUsage(provider=provider.name, model=getattr(provider, "model", ""), input_tokens=b.get("input_tokens"),
                              output_tokens=b.get("output_tokens"), cost_usd=b.get("cost_usd"), latency_ms=elapsed_ms,
                              degraded=True, reason=f"{provider.name}:{e.kind}")
        if e.kind == "timeout":  # the provider may have generated (and billed) the answer we stopped waiting for: unknown, not free
            return ModelUsage(provider=provider.name, model=getattr(provider, "model", ""), input_tokens=None, output_tokens=None,
                              cost_usd=None, latency_ms=elapsed_ms, degraded=True, reason=f"{provider.name}:timeout")
        return None

    def require_ai(self, policy: str) -> None:
        if policy != POLICY_DETERMINISTIC and not self.is_ai_available(policy) and policy == POLICY_LOCAL_ONLY:
            raise PolicyBlocked("local_only policy but no local model is configured")

    # ---- internals

    def _redact_request(self, req: LLMRequest) -> tuple[LLMRequest, RedactionReport]:
        total = RedactionReport()
        system, prompt = req.system, req.prompt
        if self.redact_hosted:
            system, r1 = redact(req.system, redact_emails=self.redact_emails)
            prompt, r2 = redact(req.prompt, redact_emails=self.redact_emails)
            total.merge(r1)
            total.merge(r2)
        return LLMRequest(task=req.task, system=system, prompt=prompt, payload={}, max_tokens=req.max_tokens, json_output=req.json_output), total

    def _breaker_open(self, name: str) -> bool:
        return name != "deterministic" and self._breakers.is_open(self._scope, name)

    def _record_failure(self, name: str) -> None:
        if name != "deterministic":
            self._breakers.failure(self._scope, name)


_log = logging.getLogger("tp.model_gateway")
_logged: set[tuple[str, str]] = set()


def build_gateway_from_env(env: dict[str, str] | None = None, **kwargs: Any) -> ModelGateway:
    """Build the gateway from the environment. Hosted inference is an EXPLICIT choice.

    TRIAGEPILOT_MODEL_PROVIDER:
      unset / "deterministic"  rules and templates only: no model, no network (the default, even if an API key is present)
      "anthropic"              Claude (needs ANTHROPIC_API_KEY; without it the gateway stays deterministic)
      "ollama"                 a local / customer-hosted OpenAI-compatible endpoint
      "auto"                   Anthropic if a key is set, else Ollama if a URL is set, else deterministic (opt-in only)
    The resolved provider is logged once per process (name only, never key material) and available from `describe()`.
    """
    e = env if env is not None else dict(os.environ)
    requested = provider_choice(e)
    egress = policy_from_env(e)
    providers: dict[str, Provider] = {"deterministic": DeterministicProvider()}
    reason = "explicit" if e.get("TRIAGEPILOT_MODEL_PROVIDER") else "default: TRIAGEPILOT_MODEL_PROVIDER is not set"
    choice = requested
    if requested in ("anthropic", "auto") and e.get("ANTHROPIC_API_KEY"):
        providers["anthropic"] = AnthropicProvider(
            api_key=e["ANTHROPIC_API_KEY"], egress=egress, base_url=e.get("ANTHROPIC_BASE_URL") or None
        )
    if requested in ("ollama", "auto", "anthropic") and e.get("TRIAGEPILOT_OLLAMA_URL"):
        providers["ollama"] = OllamaProvider(base_url=e["TRIAGEPILOT_OLLAMA_URL"], egress=egress)
    if requested == "auto":
        choice = "anthropic" if "anthropic" in providers else "ollama" if "ollama" in providers else "deterministic"
        reason = f"auto resolved to {choice}"
    elif requested == "anthropic" and "anthropic" not in providers:
        choice, reason = "deterministic", "anthropic requested but ANTHROPIC_API_KEY is not set"
    elif requested == "ollama" and "ollama" not in providers:
        providers["ollama"] = OllamaProvider(egress=egress)  # default localhost URL; must be allow-listed to be used
    elif requested not in ("deterministic", "anthropic", "ollama"):
        choice, reason = "deterministic", f"unknown TRIAGEPILOT_MODEL_PROVIDER value {requested!r}"
    gw = ModelGateway(providers, primary=choice, **kwargs)
    gw.egress = egress
    gw.resolution = {"requested": requested if e.get("TRIAGEPILOT_MODEL_PROVIDER") else "(unset)", "resolved": choice, "reason": reason}
    _announce(gw, key_present=bool(e.get("ANTHROPIC_API_KEY")))
    return gw


def _announce(gw: ModelGateway, *, key_present: bool) -> None:
    """Log the resolved provider once per process. Names only: no key, token, URL credentials or prompt content."""
    d = gw.describe()
    marker = (d["provider"], d["requested"])
    if marker in _logged:
        return
    _logged.add(marker)
    note = ""
    if key_present and d["provider"] == "deterministic" and d["requested"] in ("(unset)", "deterministic"):
        note = " (an API key is present but hosted inference was not selected; set TRIAGEPILOT_MODEL_PROVIDER to use it)"
    _log.info(
        "model provider resolved: provider=%s model=%s hosted=%s requested=%s egress_hosts=%s%s",
        d["provider"], d["model"], d["hosted"], d["requested"], d["egress_hosts"], note,
    )
