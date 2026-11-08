"""The detector registry: every IMPLEMENTED detector, keyed by id, plus config validation against each detector's JSON schema.

    REGISTRY: dict[str, Detector]       id -> the (stateless, shared) detector instance
    all_detectors() -> list[Detector]   sorted by id
    get(id) -> Detector
    resolve_config(detector, overrides) -> dict    defaults + validated overrides (raises ConfigError naming the offending key)
    validate_config(detector, overrides)           the same check without building
    catalogue() -> list[dict]                      what the API's GET /v1/detectors is built from (no tenant state)

The module list below is the full planned catalogue. A module that has not been written yet is skipped (only when THAT module is missing: any other import error is a real defect and propagates), so the
registry grows as detectors land. supply_chain detectors belong to lane DATA and register here by adding their module to ``MODULES``.

The schema validator supports exactly what the detector configs need (type, minimum, maximum, enum, items, minLength/maxLength, maxItems, additionalProperties): no third-party dependency.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Mapping
from typing import Any

from triagepilot.detectors.base import Detector

# (module, class): the whole planned catalogue; the order here is not significant (the registry sorts by id)
MODULES: tuple[tuple[str, str], ...] = (
    ("triagepilot.detectors.intrusion.discovery_burst", "DiscoveryBurst"),
    ("triagepilot.detectors.intrusion.credential_then_lateral", "CredentialThenLateral"),
    ("triagepilot.detectors.intrusion.privilege_escalation_chain", "PrivilegeEscalationChain"),
    ("triagepilot.detectors.implant.persistence", "Persistence"),
    ("triagepilot.detectors.implant.beaconing", "Beaconing"),
    ("triagepilot.detectors.implant.c2_pipe", "C2Pipe"),
    ("triagepilot.detectors.implant.injection_chain", "InjectionChain"),
    ("triagepilot.detectors.ai_agent.identity_policy", "IdentityPolicy"),
    ("triagepilot.detectors.ai_agent.decoy", "Decoy"),
    ("triagepilot.detectors.ai_agent.sandbox_spawn", "SandboxSpawn"),
    ("triagepilot.detectors.ai_agent.egress", "Egress"),
    ("triagepilot.detectors.ai_agent.tool_drift", "ToolDrift"),
    ("triagepilot.detectors.supply_chain.process_lineage", "ProcessLineage"),  # lane DATA
)


class ConfigError(ValueError):
    """A tenant's tuning does not satisfy the detector's schema."""


def _load() -> dict[str, Detector]:
    found: dict[str, Detector] = {}
    for module, cls in MODULES:
        try:
            mod = importlib.import_module(module)
        except ModuleNotFoundError as exc:
            if exc.name != module and not module.startswith(str(exc.name) + "."):
                raise  # a dependency of an existing module is missing: a real defect
            continue
        inst = getattr(mod, cls)()
        if inst.id in found:
            raise RuntimeError(f"duplicate detector id {inst.id}")
        if inst.id.split(".", 1)[0] != inst.category:
            raise RuntimeError(f"detector id {inst.id} does not start with its category {inst.category}")
        if "enabled" not in inst.default_config:
            raise RuntimeError(f"{inst.id}: default_config must include 'enabled'")
        validate_config(inst, {})
        found[inst.id] = inst
    return dict(sorted(found.items()))


def _copy(v: Any) -> Any:  # noqa: ANN401
    if isinstance(v, Mapping):
        return {k: _copy(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_copy(x) for x in v]
    return v


# ------------------------------------------------------------------------------------------------ validation
def _check(schema: Mapping[str, Any], value: Any, path: str) -> None:  # noqa: ANN401, C901
    t = schema.get("type")
    if t == "object":
        if not isinstance(value, Mapping):
            raise ConfigError(f"{path} must be an object")
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in props:
                _check(props[k], v, f"{path}.{k}")
            elif extra is False:
                raise ConfigError(f"{path}.{k} is not a setting of this detector")
            elif isinstance(extra, Mapping):
                _check(extra, v, f"{path}.{k}")
    elif t == "array":
        if not isinstance(value, (list, tuple)):
            raise ConfigError(f"{path} must be a list")
        if len(value) > schema.get("maxItems", 10_000):
            raise ConfigError(f"{path} has more than {schema['maxItems']} entries")
        for i, v in enumerate(value):
            _check(schema.get("items", {}), v, f"{path}[{i}]")
    elif t == "string":
        if not isinstance(value, str):
            raise ConfigError(f"{path} must be a string")
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", 10_000):
            raise ConfigError(f"{path} has a length outside {schema.get('minLength', 0)}..{schema.get('maxLength', 10_000)}")
    elif t == "boolean":
        if not isinstance(value, bool):
            raise ConfigError(f"{path} must be true or false")
    elif t in ("integer", "number"):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or (t == "integer" and not isinstance(value, int)):
            raise ConfigError(f"{path} must be {'a whole number' if t == 'integer' else 'a number'}")
        if "minimum" in schema and value < schema["minimum"]:
            raise ConfigError(f"{path} must be at least {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise ConfigError(f"{path} must be at most {schema['maximum']}")
    if "enum" in schema and value not in schema["enum"]:
        raise ConfigError(f"{path} must be one of {schema['enum']}")


def validate_config(detector: Detector, overrides: Mapping[str, Any]) -> None:
    """Raise ConfigError naming the first offending key. The merged config (defaults + overrides) must also satisfy the detector's cross-field rules."""
    _check(detector.config_schema, overrides, "config")
    merged = {**detector.default_config, **overrides}
    for key in ("patterns",):
        for p in merged.get(key, []):
            try:
                re.compile(p)
            except re.error as exc:
                raise ConfigError(f"config.{key}: {p!r} is not a valid regular expression ({exc})") from None
    hook = getattr(detector, "check_config", None)
    if hook is not None:
        hook(merged)  # a detector's own cross-field rules; raises ConfigError


def resolve_config(detector: Detector, overrides: Mapping[str, Any] | None = None) -> dict[str, Any]:
    overrides = dict(overrides or {})
    validate_config(detector, overrides)
    return {**_copy(detector.default_config), **_copy(overrides)}


REGISTRY: dict[str, Detector] = _load()


def all_detectors() -> list[Detector]:
    return list(REGISTRY.values())


def get(detector_id: str) -> Detector:
    try:
        return REGISTRY[detector_id]
    except KeyError:
        raise KeyError(f"unknown detector: {detector_id}") from None


def catalogue() -> list[dict[str, Any]]:
    """The tenant-independent listing: id, category, title, description, version, ATT&CK ids, required sources, default config, schema, proof state and note."""
    return [{"id": d.id, "category": d.category, "title": d.title, "description": d.description, "version": d.version, "attack_ids": list(d.attack_ids),
             "required_sources": [{"name": r.name, "description": r.description, "event_types": list(r.event_types)} for r in d.required_sources],
             "event_types": sorted(d.event_types) if d.event_types is not None else None, "default_config": _copy(d.default_config), "config_schema": _copy(d.config_schema),
             "proof_state": d.proof_state, "proof_note": d.proof_note}
            for d in REGISTRY.values()]
