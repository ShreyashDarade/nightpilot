"""Source-specific normalizers producing the versioned NormalizedEvent (FR-005)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from . import agent, elastic, infra, wazuh, winlog
from .core import NormalizeResult, ParseIssue

NORMALIZERS: dict[str, Callable[..., NormalizeResult]] = {
    "wazuh": wazuh.normalize,
    "winlog": winlog.normalize,
    "agent": agent.normalize,
    "elastic": elastic.normalize,
    "k8s_audit": infra.normalize_k8s_audit,
    "proxy": infra.normalize_proxy,
    "falco": infra.normalize_falco,
    "cloudtrail": infra.normalize_cloudtrail,
    "log_pipeline": infra.normalize_log_pipeline,
    "decoy": infra.normalize_decoy,
}

PARSER_VERSIONS = {"wazuh": wazuh.PARSER_VERSION, "winlog": winlog.PARSER_VERSION, "agent": agent.PARSER_VERSION, "elastic": elastic.PARSER_VERSION, "infra": infra.PARSER_VERSION}


def supported_sources() -> list[str]:
    return sorted(NORMALIZERS)


def normalize(source: str, raw: Any, *, tenant_id: str, raw_event_id: str, event_id: str) -> NormalizeResult:
    fn = NORMALIZERS.get(source)
    if fn is None:
        return NormalizeResult(
            "failed", issues=[ParseIssue("UNSUPPORTED_SOURCE", "source", f"no normalizer for source '{source}'")]
        )
    return fn(raw, tenant_id=tenant_id, raw_event_id=raw_event_id, event_id=event_id)


__all__ = ["NORMALIZERS", "PARSER_VERSIONS", "NormalizeResult", "ParseIssue", "normalize", "supported_sources"]
