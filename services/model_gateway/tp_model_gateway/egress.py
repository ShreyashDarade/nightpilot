"""Explicit outbound-host allowlist for the AI plane.

Investigation workers run on a network whose only outbound path is the model provider host(s). This module is the
single source of truth for those hosts, and providers refuse to talk to anything outside it (defense in depth next
to the infrastructure allowlist). The deterministic provider needs none.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

ANTHROPIC_DEFAULT_HOST = "api.anthropic.com"


class EgressDenied(Exception):
    pass


def host_of(url: str) -> str:
    return (urlparse(url if "://" in url else f"//{url}").hostname or "").lower()


@dataclass(frozen=True)
class EgressPolicy:
    hosts: frozenset[str] = field(default_factory=frozenset)

    def check(self, url: str) -> None:
        h = host_of(url)
        if h not in self.hosts:
            raise EgressDenied(f"outbound host {h!r} is not in the model-gateway egress allowlist")

    def sorted_hosts(self) -> list[str]:
        return sorted(self.hosts)


def provider_choice(env: dict[str, str]) -> str:
    """The provider the environment explicitly asks for. UNSET means "deterministic": hosted inference is an explicit
    choice, never a side effect of a key being present."""
    return (env.get("TRIAGEPILOT_MODEL_PROVIDER") or "deterministic").strip().lower()


def allowed_hosts_from_env(env: dict[str, str] | None = None) -> list[str]:
    """Hosts this deployment may contact, derived from configuration. A host is listed only if the selected provider could
    actually use it, so a stray API key with the provider unset adds nothing:

    - Anthropic host (api.anthropic.com, or the host of ANTHROPIC_BASE_URL): provider is "anthropic" or "auto" AND a key is set
    - local model host (TRIAGEPILOT_OLLAMA_URL): provider is "ollama", "auto" or "anthropic" (as its fallback) AND the URL is set
    - TRIAGEPILOT_EXTRA_EGRESS_HOSTS: comma-separated additions (e.g. an internal gateway), always honoured
    With nothing selected the list is empty: the deterministic provider needs zero egress.
    """
    e = env if env is not None else dict(os.environ)
    choice = provider_choice(e)
    hosts: set[str] = set()
    if choice in ("anthropic", "auto") and e.get("ANTHROPIC_API_KEY"):
        hosts.add(host_of(e["ANTHROPIC_BASE_URL"]) if e.get("ANTHROPIC_BASE_URL") else ANTHROPIC_DEFAULT_HOST)
    if choice in ("ollama", "auto", "anthropic") and e.get("TRIAGEPILOT_OLLAMA_URL"):
        hosts.add(host_of(e["TRIAGEPILOT_OLLAMA_URL"]))
    for extra in (e.get("TRIAGEPILOT_EXTRA_EGRESS_HOSTS") or "").split(","):
        if extra.strip():
            hosts.add(host_of(extra.strip()))
    hosts.discard("")
    return sorted(hosts)


def policy_from_env(env: dict[str, str] | None = None) -> EgressPolicy:
    return EgressPolicy(frozenset(allowed_hosts_from_env(env)))
