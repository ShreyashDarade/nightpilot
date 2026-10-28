"""Per-run gateway construction for tenants that bring their own keys.

The backend calls `build_run_gateway(settings, purpose, api_key)` once per run with the tenant's decrypted key. The gateway
holds no global keys and reads no key from the environment. A hosted call happens only if ALL of these hold:
    settings.allow_hosted is true  AND  the purpose names a hosted provider  AND  a key was supplied for it
Anything else resolves to the deterministic provider with a recorded reason (`RunSelection.reason`). Local (Ollama) needs no key
and no `allow_hosted`, only a configured URL. Breakers and HTTP pools live at process level, so building a gateway per run is cheap.
"""

from __future__ import annotations

import re
from typing import Any

from triagepilot_schemas import AISettings

from .deterministic import DETERMINISTIC_MODEL, DeterministicProvider
from .egress import EgressPolicy, host_of
from .gateway import ModelGateway
from .openai_compat import OpenAICompatProvider
from .providers import AnthropicProvider, OllamaProvider
from .registry import PROVIDERS, ProviderSpec
from .runtime import BreakerRegistry, HttpPool, default_breakers, default_pool
from .types import Provider, RunSelection

REASON_ALLOW_HOSTED_OFF = "allow_hosted_off"
REASON_PROVIDER_DETERMINISTIC = "provider_deterministic"
REASON_KEY_MISSING = "key_missing"
REASON_PURPOSE_NOT_CONFIGURED = "purpose_not_configured"
REASON_UNKNOWN_PROVIDER = "unknown_provider"
REASON_INVALID_MODEL = "invalid_model"
REASON_OLLAMA_NOT_CONFIGURED = "ollama_not_configured"

_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-/]{0,99}$")


def _region(spec: ProviderSpec, settings: AISettings, region: str | None) -> str:
    """The tenant's region for a provider. An unknown value falls back to the default: it can never select an arbitrary host."""
    r = region or getattr(settings, "provider_regions", {}).get(spec.id) or spec.default_region
    return r if r in spec.hosts else spec.default_region


def resolve_selection(settings: AISettings, purpose: str, api_key: str | None, *, region: str | None = None, ollama_url: str | None = None) -> RunSelection:
    """Apply the explicit-choice rule. Pure: no network, no key use beyond "is one present"."""
    cfg = settings.purposes.get(purpose)  # type: ignore[call-overload]
    base: dict[str, Any] = dict(
        purpose=purpose, settings_version=settings.version, max_cost_usd=settings.max_cost_per_run_usd,
        fallback_to_deterministic=settings.fallback_to_deterministic,
    )

    def det(requested: str, reason: str, cfg_: Any = None) -> RunSelection:
        return RunSelection(
            requested_provider=requested, provider="deterministic", model=DETERMINISTIC_MODEL, hosted=False, reason=reason,
            max_output_tokens=getattr(cfg_, "max_output_tokens", 2048), timeout_s=getattr(cfg_, "timeout_s", 30), **base,
        )

    if cfg is None:
        return det("deterministic", REASON_PURPOSE_NOT_CONFIGURED)
    requested = cfg.provider
    spec = PROVIDERS.get(requested)
    if spec is None:
        return det(str(requested), REASON_UNKNOWN_PROVIDER, cfg)
    if spec.adapter == "deterministic":
        return det(requested, REASON_PROVIDER_DETERMINISTIC, cfg)
    if not _MODEL.match(cfg.model or ""):
        return det(requested, REASON_INVALID_MODEL, cfg)
    if spec.hosted:
        if not settings.allow_hosted:
            return det(requested, REASON_ALLOW_HOSTED_OFF, cfg)
        if not api_key:
            return det(requested, REASON_KEY_MISSING, cfg)
    elif not ollama_url:
        return det(requested, REASON_OLLAMA_NOT_CONFIGURED, cfg)
    return RunSelection(
        requested_provider=requested, provider=requested, model=cfg.model, hosted=spec.hosted, reason="",
        region=_region(spec, settings, region) if len(spec.hosts) > 1 else None, max_output_tokens=cfg.max_output_tokens, timeout_s=cfg.timeout_s, **base,
    )


def build_run_gateway(
    settings: AISettings,
    purpose: str,
    api_key: str | None,
    *,
    region: str | None = None,
    tenant_id: str | None = None,
    ollama_url: str | None = None,
    pool: HttpPool | None = None,
    breakers: BreakerRegistry | None = None,
    anthropic_client: Any = None,  # test hook: a stand-in for the SDK client
    **gateway_kwargs: Any,
) -> ModelGateway:
    """A gateway for exactly one run and one purpose. `api_key` is the tenant's decrypted key for the selected provider.

    The key goes only into the provider object (never into a request body, prompt, exception, usage record or `describe()`).
    The egress policy allows exactly the selected provider's host, so even a provider bug cannot send the key elsewhere.
    """
    sel = resolve_selection(settings, purpose, api_key, region=region, ollama_url=ollama_url)
    # AISettings.pseudonymize_entities (default on; True until the field lands in the shared schema). A caller may override per run.
    pseudonymize = bool(gateway_kwargs.pop("pseudonymize", getattr(settings, "pseudonymize_entities", True)))
    providers: dict[str, Provider] = {"deterministic": DeterministicProvider()}
    egress = EgressPolicy()
    if sel.provider != "deterministic":
        spec = PROVIDERS[sel.provider]
        if spec.adapter == "anthropic_sdk":
            egress = EgressPolicy(frozenset({spec.host(sel.region)}))
            p = AnthropicProvider(
                api_key=api_key, model=sel.model, max_output_tokens=sel.max_output_tokens, fallbacks=False,
                egress=egress, base_url=f"https://{spec.host(sel.region)}", client=anthropic_client,
            )
            p.effort = None  # no environment-driven tuning on a tenant's key
            providers["anthropic"] = p
        elif spec.id == "ollama":
            egress = EgressPolicy(frozenset({host_of(ollama_url or "")}))
            providers["ollama"] = OllamaProvider(base_url=ollama_url, model=sel.model, egress=egress)
        else:
            egress = EgressPolicy(frozenset({spec.host(sel.region)}))
            providers[spec.id] = OpenAICompatProvider(
                spec, api_key=api_key, model=sel.model, region=sel.region, max_output_tokens=sel.max_output_tokens, purpose=purpose,
                pool=pool or default_pool(), egress=egress,
            )
    gw = ModelGateway(
        providers, primary=sel.provider, call_timeout_s=float(sel.timeout_s), allow_deterministic_fallback=sel.fallback_to_deterministic,
        breakers=breakers or default_breakers(), breaker_scope=tenant_id or settings.tenant_id, redact_hosted=settings.redact_before_hosted,
        pseudonymize=pseudonymize,
        selection=sel, **gateway_kwargs,
    )
    gw.egress = egress
    gw.resolution = {"requested": sel.requested_provider, "resolved": sel.provider, "reason": sel.reason or "selected in tenant AI settings"}
    return gw
