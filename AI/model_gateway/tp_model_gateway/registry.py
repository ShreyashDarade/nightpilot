"""Supported providers: hosts, API quirks, and the bundled model catalog.

Everything here was checked against the providers' official documentation on PRICES_RETRIEVED (see `PRICE_SOURCES`).
Prices are USD per million tokens. A price that the official page did not let us confirm is None, so cost is reported as
"unmetered" instead of a guess. Things we could NOT confirm are listed in `UNCONFIRMED` and surfaced by the tests, so they
are not forgotten when a provider's docs change. The live model list (`list_models`) is the source of truth for ids.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from triagepilot_schemas import AIModelInfo

PRICES_RETRIEVED = "2026-10-28"

PRICE_SOURCES = {
    "anthropic": "https://platform.claude.com/docs/en/about-claude/pricing",
    "openai": "https://developers.openai.com/api/docs/pricing",
    "mistral": "https://docs.mistral.ai/inference/pricing",
    "moonshot": "https://platform.kimi.ai/docs/pricing/chat",  # tables did not render when fetched: no prices confirmed
}


@dataclass(frozen=True)
class Price:
    """USD per million tokens. Above `short_limit` input tokens the long-context rates apply; if those are None the
    cost of such a call is unknown (None), never extrapolated."""

    input: float
    output: float
    short_limit: int | None = None
    long_input: float | None = None
    long_output: float | None = None

    def cost(self, input_tokens: int, output_tokens: int) -> float | None:
        pin, pout = self.input, self.output
        if self.short_limit is not None and input_tokens > self.short_limit:
            if self.long_input is None or self.long_output is None:
                return None
            pin, pout = self.long_input, self.long_output
        # Cached input tokens are billed at the full input rate here: an upper bound, never an under-count.
        return round(input_tokens / 1e6 * pin + output_tokens / 1e6 * pout, 6)


@dataclass(frozen=True)
class CatalogModel:
    id: str
    display_name: str
    context_window: int | None
    price: Price | None
    recommended_for: tuple[str, ...] = ()
    supports_json: bool = True
    cheap: bool = False  # the economy-class model the catalog recommends for every purpose; live tests may use only these

    def info(self) -> AIModelInfo:
        return AIModelInfo(
            id=self.id, display_name=self.display_name, context_window=self.context_window,
            input_usd_per_mtok=self.price.input if self.price else None, output_usd_per_mtok=self.price.output if self.price else None,
            supports_json=self.supports_json, recommended_for=list(self.recommended_for), source="catalog",
        )


@dataclass(frozen=True)
class ProviderSpec:
    id: str
    name: str
    hosted: bool
    key_required: bool
    hosts: dict[str, str]  # region -> API host
    default_region: str = "global"
    adapter: str = "openai_compat"  # "anthropic_sdk" | "openai_compat" | "deterministic"
    chat_path: str = "/v1/chat/completions"
    models_path: str = "/v1/models"
    token_param: str = "max_tokens"  # the request field that caps generated tokens
    system_role: str = "system"
    json_mode: bool = True  # response_format {"type": "json_object"} supported
    reasoning_models: tuple[str, ...] = ()  # id prefixes whose hidden reasoning tokens count against the output cap
    reasoning_floor: int = 4096  # minimum output cap for those models, so reasoning cannot starve the answer
    optional_params: tuple[str, ...] = ()  # sent first; dropped (once, remembered) if the provider answers 400 about them
    efforts: dict[str, str] = field(default_factory=dict)  # purpose -> `reasoning_effort` for reasoning models (latency vs depth)
    quota_codes: frozenset[str] = frozenset()  # 429 error codes that mean "out of money", which retrying cannot fix
    models: tuple[CatalogModel, ...] = ()
    defaults: dict[str, str] = field(default_factory=dict)  # purpose -> recommended (fast) model id

    def host(self, region: str | None = None) -> str:
        return self.hosts.get(region or self.default_region, self.hosts[self.default_region])

    def model(self, model_id: str) -> CatalogModel | None:
        return next((m for m in self.models if m.id == model_id), None)

    def system_role_for(self, model_id: str) -> str:
        return self.system_role


# ---------------------------------------------------------------- Anthropic (prices and ids: pricing + models overview pages)
_ANTHROPIC = ProviderSpec(
    id="anthropic", name="Anthropic Claude", hosted=True, key_required=True, hosts={"global": "api.anthropic.com"}, adapter="anthropic_sdk",
    models=(
        CatalogModel("claude-fable-5-1", "Claude Fable 5.1 (higher cost)", 1_000_000, Price(10.0, 50.0), ()),
        CatalogModel("claude-opus-5-5", "Claude Opus 5.5 (higher cost)", 1_000_000, Price(4.0, 20.0), ()),
        CatalogModel("claude-sonnet-5-5", "Claude Sonnet 5.5 (higher cost)", 1_000_000, Price(2.0, 10.0), ()),
        # priced by prompt size: $0.10/$0.50 up to 100,000 prompt tokens, $0.50/$2.50 above (both rows quoted from the page)
        CatalogModel("claude-haiku-5-5", "Claude Haiku 5.5 (recommended, lowest cost)", 1_000_000, Price(0.10, 0.50, 100_000, 0.50, 2.50), ("investigation", "report_narration", "hunt_ranking"), cheap=True),
    ),
    defaults={"investigation": "claude-haiku-5-5", "report_narration": "claude-haiku-5-5", "hunt_ranking": "claude-haiku-5-5"},
)

# ---------------------------------------------------------------- OpenAI (Chat Completions; Standard tier, short-context rows)
_OPENAI_REASONING = ("gpt-5", "gpt-6", "o1", "o3", "o4")
_OPENAI_QUOTA = frozenset({"insufficient_quota", "credit_balance_exhausted", "organization_spend_limit_exceeded", "project_spend_limit_exceeded", "organization_usage_limit_exceeded"})
_OPENAI = ProviderSpec(
    id="openai", name="OpenAI", hosted=True, key_required=True, hosts={"global": "api.openai.com"},
    token_param="max_completion_tokens", system_role="developer", reasoning_models=_OPENAI_REASONING, quota_codes=_OPENAI_QUOTA,
    optional_params=("reasoning_effort",), efforts={"investigation": "medium", "report_narration": "low", "hunt_ranking": "low"},
    models=(
        CatalogModel("gpt-6-astra", "GPT-6 Astra (higher cost)", 1_050_000, Price(10.0, 50.0, 272_000), ()),
        CatalogModel("gpt-6.1-sol", "GPT-6.1 Sol (higher cost)", None, Price(2.0, 10.0, 272_000), ()),
        CatalogModel("gpt-6.1-terra", "GPT-6.1 Terra (higher cost)", 1_050_000, Price(1.0, 5.0, 272_000), ()),
        CatalogModel("gpt-6-luna", "GPT-6 Luna (recommended, lowest cost)", 1_050_000, Price(0.10, 0.50, 272_000), ("investigation", "report_narration", "hunt_ranking"), cheap=True),
        CatalogModel("gpt-5.4-mini", "GPT-5.4 mini (higher cost)", 400_000, Price(0.75, 4.50), ()),
    ),
    defaults={"investigation": "gpt-6-luna", "report_narration": "gpt-6-luna", "hunt_ranking": "gpt-6-luna"},
)

# ---------------------------------------------------------------- Mistral
_MISTRAL = ProviderSpec(
    id="mistral", name="Mistral AI", hosted=True, key_required=True, hosts={"global": "api.mistral.ai"},
    # The request schema has additionalProperties:false and no max_completion_tokens / developer role: send only documented fields.
    token_param="max_tokens",
    models=(
        # "Mistral Medium 3.5": $1.5 in / $7.5 out on docs.mistral.ai/inference/pricing; the id `mistral-medium-3-5` is the one the reasoning guide uses.
        CatalogModel("mistral-medium-3-5", "Mistral Medium 3.5 (higher cost)", None, Price(1.5, 7.5), ()),
        # Aliases: the pricing page does not say which id each priced row belongs to and the docs disagree on alias targets, so no price.
        CatalogModel("mistral-small-latest", "Mistral Small (latest, higher cost)", None, None, ()),
        CatalogModel("ministral-8b-latest", "Ministral 8B (recommended, lowest cost)", None, None, ("investigation", "report_narration", "hunt_ranking"), cheap=True),
    ),
    defaults={"investigation": "ministral-8b-latest", "report_narration": "ministral-8b-latest", "hunt_ranking": "ministral-8b-latest"},
)

# ---------------------------------------------------------------- Moonshot (Kimi): no price could be confirmed, so every price is None
_MOONSHOT = ProviderSpec(
    id="moonshot", name="Moonshot Kimi", hosted=True, key_required=True,
    hosts={"global": "api.moonshot.ai", "cn": "api.moonshot.cn"}, token_param="max_completion_tokens",
    reasoning_models=("kimi-k3", "kimi-k2.7", "kimi-k2.6"), optional_params=("reasoning_effort",),
    efforts={"investigation": "high", "report_narration": "low", "hunt_ranking": "low"},  # K3 accepts low/high/max (default max: slow)
    quota_codes=frozenset({"exceeded_current_quota_error"}),
    models=(
        CatalogModel("kimi-k3.1-pro", "Kimi K3.1 Pro (slower; price unconfirmed)", 1_048_576, None, ()),
        CatalogModel("kimi-k3.1-pro-highspeed", "Kimi K3.1 Pro high speed (recommended)", 1_048_576, None, ("investigation", "report_narration", "hunt_ranking"), cheap=True),
        CatalogModel("kimi-k3", "Kimi K3 (slower; price unconfirmed)", 1_048_576, None, ()),
    ),
    defaults={"investigation": "kimi-k3.1-pro-highspeed", "report_narration": "kimi-k3.1-pro-highspeed", "hunt_ranking": "kimi-k3.1-pro-highspeed"},
)

_OLLAMA = ProviderSpec(id="ollama", name="Ollama (local)", hosted=False, key_required=False, hosts={"global": ""}, adapter="openai_compat")
_DETERMINISTIC = ProviderSpec(id="deterministic", name="Deterministic (no model)", hosted=False, key_required=False, hosts={"global": ""}, adapter="deterministic")

PROVIDERS: dict[str, ProviderSpec] = {s.id: s for s in (_ANTHROPIC, _OPENAI, _MISTRAL, _MOONSHOT, _OLLAMA, _DETERMINISTIC)}
HOSTED_PROVIDERS = tuple(s.id for s in PROVIDERS.values() if s.hosted)

# The fixed egress allowlist for the worker (proj-hit-f6): one host per hosted provider. `api.moonshot.cn` is added only for a
# tenant that explicitly selects the cn region; the per-call check still allows only the SELECTED provider's host.
SUPPORTED_HOSTS: tuple[str, ...] = tuple(sorted(s.hosts["global"] for s in PROVIDERS.values() if s.hosted))
OPTIONAL_REGION_HOSTS: tuple[str, ...] = ("api.moonshot.cn",)

# Measured live 2026-10-28 (see evals.runner.calibration_notes()["hosted_model_latency"]): plan 5.6-10.7 s, synthesis 27-40 s, executive narration 13-21 s (and ~30 s for the backend's ~2,400-token input), hunt ranking 4-16 s, for 1,100-3,100
# output tokens (reasoning tokens count against the cap on OpenAI and Moonshot). The limits leave about 2x headroom over the slowest run.
RECOMMENDED_MAX_OUTPUT_TOKENS = {"investigation": 8192, "report_narration": 4096, "hunt_ranking": 2048}
RECOMMENDED_TIMEOUT_S = {"investigation": 75, "report_narration": 60, "hunt_ranking": 30}

# What we could not confirm from official pages on PRICES_RETRIEVED. Shown by `provider_catalog()` so nothing is silent.
UNCONFIRMED: dict[str, list[str]] = {
    "anthropic": [
        "claude-sonnet-5 / claude-opus-5 (legacy) are not in the catalog: the Sonnet 5 price footnote and the id strings were not verified",
        "x-api-key on GET /v1/models: the docs example shows a Bearer token; the SDK is used, which sends x-api-key",
    ],
    "openai": [
        "finish_reason values and the refusal field are not documented on the pages read: handled defensively",
        "whether every model accepts the `system` role: `developer` is used for gpt-5/gpt-6/o-series",
        "the long-context threshold (272,000 input tokens) is from the pricing table's headings; above it cost is reported unmetered",
        "gpt-6.1-sol context window",
        "which models reject `reasoning_effort`: it is sent first and dropped on a 400",
    ],
    "mistral": [
        "which API id each priced row belongs to (docs disagree on -latest alias targets): only mistral-medium-3-5 is priced, aliases are unmetered",
        "which models support json_object / json_schema (the prompt must contain the word JSON: it is added if missing). ministral-8b-latest is the recommended default because the official structured-output example uses it; that is evidence it supports structured output, not a per-model support list",
        "ministral-8b-latest has no confirmed price (the pricing page does not map rows to ids), so its cost is unmetered; the 'cheapest' claim rests on the pricing page listing Ministral 3 8B at $0.15 in / $0.15 out",
        "rate-limit headers other than X-RateLimit-Remaining, retry-after, and example bodies for 401/429/5xx (both {error:{}} and {object:error} and 422 {detail:[]} shapes are handled)",
        "a workspace spend-cap 429 is indistinguishable from a rate limit, so it is retried at most twice",
        "the nested shape of thinking chunks when content is a chunk list (only type=text chunks are read)",
    ],
    "moonshot": [
        "which Moonshot model is cheapest: no price could be read, so the recommended model is the smallest and fastest K3 variant (kimi-k3.1-pro-highspeed, about 2-3x the speed of the others per the docs), not a confirmed cheapest",
        "every price (the pricing tables did not render): cost is unmetered",
        "api.moonshot.cn: not in any fetched page (platform.moonshot.cn redirects to platform.kimi.com); kept as an explicit region option",
        "per-model json_object support and whether it combines with thinking",
        "rate-limit headers on the chat endpoint (only Retry-After is documented, for engine_overloaded_error)",
        "temperature is fixed per model, so it is never sent",
    ],
}


def spec(provider: str) -> ProviderSpec | None:
    return PROVIDERS.get(provider)


def catalog_models(provider: str) -> list[AIModelInfo]:
    s = PROVIDERS.get(provider)
    return [m.info() for m in s.models] if s else []


def cheap_models(provider: str) -> set[str]:
    """Model ids the catalog marks as the economy class for this provider. Live tests are restricted to these."""
    s = PROVIDERS.get(provider)
    return {m.id for m in s.models if m.cheap} if s else set()


def recommended_model(provider: str, purpose: str) -> str | None:
    s = PROVIDERS.get(provider)
    return s.defaults.get(purpose) if s else None


def price_for(provider: str, model: str) -> Price | None:
    s = PROVIDERS.get(provider)
    m = s.model(model) if s else None
    return m.price if m else None


def provider_catalog() -> list[dict[str, object]]:
    """What the backend needs to render the provider menu and configure egress. No key material."""
    return [
        {"id": s.id, "name": s.name, "hosted": s.hosted, "api_host": (s.host() or None) if s.id != "deterministic" else None, "key_required": s.key_required,
         "regions": sorted(s.hosts) if len(s.hosts) > 1 else [], "recommended": dict(s.defaults), "price_source": PRICE_SOURCES.get(s.id),
         "prices_retrieved": PRICES_RETRIEVED if any(m.price for m in s.models) else None, "unconfirmed": list(UNCONFIRMED.get(s.id, []))}
        for s in PROVIDERS.values()
    ]
