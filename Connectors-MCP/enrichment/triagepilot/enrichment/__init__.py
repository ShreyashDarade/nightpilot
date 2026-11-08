"""Offline threat-intel enrichment from the real fetched datasets: CISA KEV lookup with a verdict helper, and the MITRE ATT&CK catalog."""

from .attack_data import (
    TECHNIQUES,
    Resolution,
    Technique,
    aliases,
    attack_source,
    resolve,
    revoked_ids_for,
    tactics,
    tactics_of,
)
from .datasets import DatasetUnavailable
from .indicators import (
    infer_indicator_type,
    is_allowlisted,
    lookup_indicator,
    lookup_many,
    valid_observations,
    verdict_for,
)
from .provider import (
    CachedIntelProvider,
    OfflineIntelProvider,
    default_provider,
    normalize_indicator,
    technique_card,
    technique_info,
)
from .sigma import (
    FIELD_MAP,
    SUPPORTED_LOGSOURCES,
    SigmaAttackMapping,
    SigmaValidation,
    sigma_tags_to_attack,
    validate_sigma,
)
from .sigma_hunt import SigmaHunt, sigma_to_hunt

__all__ = [
    "SigmaHunt",
    "sigma_to_hunt",
    "FIELD_MAP",
    "SUPPORTED_LOGSOURCES",
    "SigmaAttackMapping",
    "SigmaValidation",
    "sigma_tags_to_attack",
    "validate_sigma",
    "DatasetUnavailable",
    "attack_source",
    "tactics",
    "Resolution",
    "resolve",
    "aliases",
    "revoked_ids_for",
    "TACTICS",
    "ATTACK_VERSION",
    "TECHNIQUES",
    "CachedIntelProvider",
    "OfflineIntelProvider",
    "Technique",
    "default_provider",
    "infer_indicator_type",
    "is_allowlisted",
    "lookup_indicator",
    "lookup_many",
    "normalize_indicator",
    "tactics_of",
    "technique_card",
    "technique_info",
    "valid_observations",
    "verdict_for",
]


def __getattr__(name: str):  # lazy, so `import triagepilot.enrichment` never reads the 49 MB ATT&CK bundle
    if name == "TACTICS":
        return tactics()
    if name == "ATTACK_VERSION":
        return attack_source().version
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
