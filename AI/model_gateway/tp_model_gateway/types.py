"""Gateway request/response types and the Provider interface."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

ErrorKind = Literal[
    "timeout", "rate_limit", "quota", "server", "connection", "auth", "bad_request", "bad_response", "refusal", "blocked", "unavailable"
]


class ProviderError(Exception):
    """A model call failed. `retryable` tells the gateway whether bounded retries make sense."""

    def __init__(self, kind: ErrorKind, message: str, *, retryable: bool, retry_after_s: float | None = None, billed: dict[str, Any] | None = None):
        super().__init__(message)
        self.kind = kind
        self.retryable = retryable
        self.retry_after_s = retry_after_s
        # What a FAILED call may have cost, when the provider got far enough to bill it (an unusable 200, a refusal, a truncation):
        # {"input_tokens": int | None, "output_tokens": int | None, "cost_usd": float | None} (None = not reported). The attribute itself is None = the call was never billed (401, 429, connect).
        self.billed = billed
        self.failed_usage: list[Any] = []  # ModelUsage rows for failed hosted attempts that may have cost money, set by the gateway


class CallCancelled(Exception):
    """The caller cancelled the run while the gateway was working for it: no further provider attempt, retry or backoff is made. `failed_usage` holds hosted attempts that may already have been billed."""

    def __init__(self) -> None:
        super().__init__("model call cancelled by the caller")
        self.failed_usage: list[Any] = []


class PolicyBlocked(ProviderError):
    """Routing policy forbids every candidate provider (e.g. local_only with no local model)."""

    def __init__(self, message: str):
        super().__init__("blocked", message, retryable=False)


@dataclass
class LLMRequest:
    """One model call.

    `system` + `prompt` are what text-generating providers see. `payload` is the same information in
    structured form, used by the deterministic provider (which never reads `prompt`).
    """

    task: str  # "plan" | "synthesize" | "repair" | ...
    system: str
    prompt: str
    payload: dict[str, Any] = field(default_factory=dict)
    max_tokens: int = 4096
    json_output: bool = True
    # (kind, value) pairs the run observed (hosts, users, IPs, ...): what a hosted call must pseudonymise. Set by the caller; never sent to a provider.
    entities: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class LLMResponse:
    text: str
    provider: str
    model: str
    input_tokens: int | None = 0  # None = the provider reported no usage (unknown, not zero): see usage_reported
    output_tokens: int | None = 0
    latency_ms: int = 0
    cost_usd: float | None = 0.0  # None = the price or the provider's usage report is missing (never guessed): reported as unmetered
    usage_reported: bool = True  # False: the provider's 200 carried no usable token counts, so tokens are unknown (0 here) and cost is None
    request_id: str | None = None


class Provider(Protocol):
    name: str
    model: str
    is_hosted: bool  # True = data leaves the deployment boundary; blocked under local_only

    def complete(self, req: LLMRequest, *, timeout_s: float) -> LLMResponse: ...


@dataclass(frozen=True)
class RunSelection:
    """What one run will use for one purpose, and why. Contains no key material."""

    purpose: str
    requested_provider: str  # what the tenant's settings asked for
    provider: str  # what the run actually uses ("deterministic" unless every condition for hosted use held)
    model: str
    hosted: bool
    reason: str  # "" for the requested provider, else why the run is deterministic (see byok.REASON_*)
    settings_version: int
    region: str | None = None
    max_output_tokens: int = 2048
    timeout_s: int = 30
    max_cost_usd: float = 0.5
    fallback_to_deterministic: bool = True
