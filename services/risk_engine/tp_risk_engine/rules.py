"""Min-priority rule evaluation (spec 7.2 + Phase 1.5 forced-Critical rules).

Event-level conditions must all hold on the SAME event, so "sandbox network AND egress AND not allowlisted" cannot be
satisfied by three unrelated events. Alert-level conditions look at the whole input. Unknown keys invalidate a rule:
a typo must not silently turn into a broader (or empty) rule.
"""

from __future__ import annotations

from typing import Any

from triagepilot_schemas import NormalizedEvent, Priority, ScoreInputs

from . import components as C

_EVENT_KEYS = {
    "technique", "event_type", "event_type_in", "field", "equals", "field_in",
    "entity_label", "entity_label_in", "unless_any_field", "any_of",
}
_ALERT_KEYS = {"known_exploited", "asset_criticality_gte", "intel_confidence_gte", "privileged_identity"}
_META_KEYS = {"id", "min", "description"}
_FALSEY_STRINGS = {"", "false", "no", "0", "none", "null"}


def validate_rule(rule: dict[str, Any], *, nested: bool = False) -> list[str]:
    """Problems with a rule definition (empty list = valid)."""
    problems: list[str] = []
    allowed = _EVENT_KEYS | (set() if nested else _ALERT_KEYS | _META_KEYS)
    for k in rule:
        if k not in allowed:
            problems.append(f"unknown key {k!r}")
    if not nested:
        try:
            Priority(rule.get("min"))
        except ValueError:
            problems.append(f"invalid min priority {rule.get('min')!r}")
    if "equals" in rule and "field" not in rule:
        problems.append("'equals' needs 'field'")
    for sub in rule.get("any_of", []) or []:
        if not isinstance(sub, dict):
            problems.append("any_of entries must be objects")
        else:
            problems.extend(validate_rule(sub, nested=True))
    if "any_of" in rule and not rule["any_of"]:
        problems.append("empty any_of")
    if not any(k in rule for k in (_EVENT_KEYS | _ALERT_KEYS) - {"unless_any_field", "equals"}):
        problems.append("rule has no conditions")
    return problems


def _present(v: Any) -> bool:
    if v is None or v is False:
        return False
    if isinstance(v, str):
        return v.strip().lower() not in _FALSEY_STRINGS
    return bool(v)


def _event_matches(rule: dict[str, Any], ev: NormalizedEvent) -> bool:
    if "technique" in rule:
        want = rule["technique"]
        if not any(t == want or t.startswith(want + ".") for t in ev.attack_techniques):
            return False
    if "event_type" in rule and ev.event_type != rule["event_type"]:
        return False
    if "event_type_in" in rule and ev.event_type not in rule["event_type_in"]:
        return False
    if "field" in rule and C._lookup(ev, rule["field"]) != rule.get("equals", True):
        return False
    for fld, values in (rule.get("field_in") or {}).items():
        if C._lookup(ev, fld) not in values:
            return False
    labels = {lbl.lower() for ent in ev.entities for lbl in ent.labels}
    if "entity_label" in rule and rule["entity_label"].lower() not in labels:
        return False
    if "entity_label_in" in rule and not labels & {x.lower() for x in rule["entity_label_in"]}:
        return False
    if any(_present(C._lookup(ev, f)) for f in rule.get("unless_any_field", [])):
        return False
    if "any_of" in rule and not any(_event_matches(sub, ev) for sub in rule["any_of"]):
        return False
    return True


def rule_matches(rule: dict[str, Any], inputs: ScoreInputs) -> bool:
    if validate_rule(rule):
        return False
    event_level = any(k in rule for k in _EVENT_KEYS - {"unless_any_field"})
    if event_level and not any(_event_matches(rule, ev) for ev in inputs.events):
        return False
    if rule.get("known_exploited") and not C.known_exploited(inputs):
        return False
    if "asset_criticality_gte" in rule:
        crit = C.max_asset_criticality(inputs)
        if crit is None or crit < rule["asset_criticality_gte"]:
            return False
    if "intel_confidence_gte" in rule and not any(
        o.confidence >= rule["intel_confidence_gte"] for o in inputs.intel_matches
    ):
        return False
    if rule.get("privileged_identity") and not C.has_privileged_identity(inputs):
        return False
    return True


event_matches = _event_matches  # public alias for chain stage mapping
