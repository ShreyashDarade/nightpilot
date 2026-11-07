"""TriagePilot threat detectors: deterministic, explainable behaviour logic over normalized events. See ``base`` for the contract and ``registry`` for the catalogue."""

from tp_detectors.base import (
    CATEGORIES,
    ENTITY_KINDS,
    SEVERITIES,
    Detector,
    EntityRef,
    Finding,
    InMemoryStateBackend,
    RequiredSource,
    StateStore,
    Threshold,
    run_detectors,
    stamp,
    window,
)
from tp_detectors.registry import (
    REGISTRY,
    ConfigError,
    all_detectors,
    catalogue,
    get,
    resolve_config,
    validate_config,
)

__all__ = [
    "CATEGORIES", "ENTITY_KINDS", "REGISTRY", "SEVERITIES", "ConfigError", "Detector", "EntityRef", "Finding", "InMemoryStateBackend", "RequiredSource", "StateStore", "Threshold",
    "all_detectors", "catalogue", "get", "resolve_config", "run_detectors", "stamp", "validate_config", "window",
]
