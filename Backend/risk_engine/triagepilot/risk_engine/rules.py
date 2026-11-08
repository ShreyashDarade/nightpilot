"""Min-priority rule evaluation (spec 7.2 + Phase 1.5 forced-Critical rules).

Event-level conditions must all hold on the SAME event, so "sandbox network AND egress AND not allowlisted" cannot be
satisfied by three unrelated events. Alert-level conditions look at the whole input. Unknown keys invalidate a rule:
a typo must not silently turn into a broader (or empty) rule.
"""

from __future__ import annotations

import re
from typing import Any

from triagepilot_schemas import NormalizedEvent, Priority, ScoreInputs

from . import components as C
from .spray import SprayAgg
from .spray import validate_config as _validate_spray

# risk-policy-1.4 additions (older policies use none of them, so their scores reproduce unchanged): `field_ticket_id` (the named field holds a
# well-formed change-ticket id), `field_in_ci` (like field_in, case-insensitive strings), `entity_in` ({kind: [values]}, case-insensitive) and,
# at alert level, `all_of` (every sub-rule of event-level conditions must match SOME event of the alert).
_EVENT_KEYS = {
    "technique", "event_type", "event_type_in", "field", "equals", "field_in",
    "entity_label", "entity_label_in", "unless_any_field", "any_of",
    "field_ticket_id", "field_in_ci", "entity_in",
}
_ALERT_KEYS = {"known_exploited", "asset_criticality_gte", "intel_confidence_gte", "privileged_identity", "all_of", "auth_spray"}
_META_KEYS = {"id", "min", "description"}
_FALSEY_STRINGS = {"", "false", "no", "0", "none", "null"}
TICKET_ID = re.compile(r"^[A-Za-z]{2,10}-\d{1,8}$")  # a structured change-ticket id (CHG-2201); a sentence in a log field is not one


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
    if "all_of" in rule:
        subs = rule["all_of"]
        if not isinstance(subs, list) or not subs:
            problems.append("all_of must be a non-empty list")
        else:
            for sub in subs:
                if not isinstance(sub, dict):
                    problems.append("all_of entries must be objects")
                else:
                    problems.extend(validate_rule(sub, nested=True))
    if "auth_spray" in rule:  # an alert-level aggregate over the failed-authentication events (triagepilot.risk_engine.spray); only the opt-in pack spray-signal-1.5 uses it
        problems.extend(_validate_spray(rule["auth_spray"]))
    if "field_ticket_id" in rule and not isinstance(rule["field_ticket_id"], str):
        problems.append("'field_ticket_id' must name a field")
    for key in ("field_in_ci", "entity_in"):
        if key in rule and (not isinstance(rule[key], dict) or not all(isinstance(v, list) for v in rule[key].values())):
            problems.append(f"{key!r} must map a name to a list of values")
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
    if "field_ticket_id" in rule:
        v = C._lookup(ev, rule["field_ticket_id"])
        if not (isinstance(v, str) and TICKET_ID.match(v.strip())):
            return False
    for fld, values in (rule.get("field_in_ci") or {}).items():
        v = C._lookup(ev, fld)
        if v is None or str(v).strip().lower() not in {str(x).strip().lower() for x in values}:
            return False
    for kind, values in (rule.get("entity_in") or {}).items():
        wanted = {str(x).strip().lower() for x in values}
        if not any(ent.kind == kind and ent.value.strip().lower() in wanted for ent in ev.entities):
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
    if "all_of" in rule and not all(any(_event_matches(sub, ev) for ev in inputs.events) for sub in rule["all_of"]):
        return False
    if "auth_spray" in rule:
        agg = SprayAgg(rule["auth_spray"])
        for ev in inputs.events:
            agg.add(ev)
        if not agg.matches({e.value: {x.lower() for x in e.labels} for e in inputs.asset_context if e.kind == "ip"}):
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


# ---------------------------------------------------------------- dampening (risk-policy-1.4): a structured CAP, never a suppression
_DAMPEN_KEYS = {"id", "when", "unless", "max_priority", "description"}
_DAMPEN_UNLESS_KEYS = {"known_exploited", "intel_confidence_gte", "privileged_identity"}


def validate_dampening(rule: dict[str, Any]) -> list[str]:
    """Problems with a dampening rule (empty = valid). `when` is {"all_events": <event-level rule>}: it must hold on EVERY event of the alert, so an
    alert that mixes a ticketed change with anything else is never dampened. Conditions are structured fields only, never free text."""
    problems = [f"unknown key {k!r}" for k in rule if k not in _DAMPEN_KEYS]
    when = rule.get("when")
    if not isinstance(when, dict) or set(when) != {"all_events"} or not isinstance(when["all_events"], dict):
        problems.append("'when' must be {'all_events': <event-level conditions>}")
    else:
        problems.extend(validate_rule(when["all_events"], nested=True))
        if not any(k in when["all_events"] for k in _EVENT_KEYS - {"unless_any_field", "equals"}):
            problems.append("'all_events' has no conditions")
    unless = rule.get("unless", {})
    if not isinstance(unless, dict):
        problems.append("'unless' must be an object")
    else:
        problems.extend(f"unknown unless key {k!r}" for k in unless if k not in _DAMPEN_UNLESS_KEYS)
    try:
        if Priority(rule.get("max_priority")) in (Priority.CRITICAL,):
            problems.append("max_priority must be below critical")
    except ValueError:
        problems.append(f"invalid max_priority {rule.get('max_priority')!r}")
    return problems


def dampening_matches(rule: dict[str, Any], inputs: ScoreInputs) -> bool:
    if validate_dampening(rule) or not inputs.events:
        return False
    cond = rule["when"]["all_events"]
    if not all(_event_matches(cond, ev) for ev in inputs.events):
        return False
    unless = rule.get("unless", {})
    if unless.get("known_exploited") and C.known_exploited(inputs):
        return False
    if "intel_confidence_gte" in unless and any(o.confidence >= unless["intel_confidence_gte"] for o in inputs.intel_matches):
        return False
    if unless.get("privileged_identity") and C.has_privileged_identity(inputs):
        return False
    return True
