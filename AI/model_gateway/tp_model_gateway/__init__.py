"""Model gateway: providers, routing policy, redaction, metering."""

from .byok import build_run_gateway, resolve_selection
from .costs import CostSummary, cost_summary, token_totals
from .deterministic import DETERMINISTIC_MODEL, DeterministicProvider
from .egress import EgressDenied, EgressPolicy, allowed_hosts_from_env, policy_from_env
from .gateway import (
    POLICY_DETERMINISTIC,
    POLICY_HOSTED_DEFAULT,
    POLICY_LOCAL_ONLY,
    GatewayResult,
    ModelGateway,
    build_gateway_from_env,
)
from .models_api import list_models, list_models_detailed, test_connection
from .openai_compat import OpenAICompatProvider
from .providers import AnthropicProvider, OllamaProvider, cost_usd
from .pseudonym import Pseudonymizer, entities_from_evidence
from .registry import (
    OPTIONAL_REGION_HOSTS,
    PROVIDERS,
    RECOMMENDED_MAX_OUTPUT_TOKENS,
    RECOMMENDED_TIMEOUT_S,
    SUPPORTED_HOSTS,
    catalog_models,
    cheap_models,
    provider_catalog,
    recommended_model,
)
from .runtime import BreakerRegistry, HttpPool, reset_provider_state
from .safety import RedactionReport, find_injection, find_injection_in_any, redact
from .types import (
    CallCancelled,
    LLMRequest,
    LLMResponse,
    PolicyBlocked,
    Provider,
    ProviderError,
    RunSelection,
)

test_connection.__test__ = False  # type: ignore[attr-defined]  # not a pytest test, despite the name

__all__ = [
    "CallCancelled",
    "Pseudonymizer",
    "entities_from_evidence",
    "CostSummary",
    "cost_summary",
    "token_totals",
    "OPTIONAL_REGION_HOSTS",
    "PROVIDERS",
    "RECOMMENDED_MAX_OUTPUT_TOKENS",
    "RECOMMENDED_TIMEOUT_S",
    "SUPPORTED_HOSTS",
    "BreakerRegistry",
    "HttpPool",
    "OpenAICompatProvider",
    "RunSelection",
    "build_run_gateway",
    "catalog_models",
    "cheap_models",
    "list_models",
    "list_models_detailed",
    "provider_catalog",
    "recommended_model",
    "reset_provider_state",
    "resolve_selection",
    "test_connection",
    "DETERMINISTIC_MODEL",
    "POLICY_DETERMINISTIC",
    "POLICY_HOSTED_DEFAULT",
    "POLICY_LOCAL_ONLY",
    "AnthropicProvider",
    "DeterministicProvider",
    "EgressDenied",
    "EgressPolicy",
    "GatewayResult",
    "LLMRequest",
    "LLMResponse",
    "ModelGateway",
    "OllamaProvider",
    "PolicyBlocked",
    "Provider",
    "ProviderError",
    "RedactionReport",
    "allowed_hosts_from_env",
    "build_gateway_from_env",
    "policy_from_env",
    "cost_usd",
    "find_injection",
    "find_injection_in_any",
    "redact",
]
