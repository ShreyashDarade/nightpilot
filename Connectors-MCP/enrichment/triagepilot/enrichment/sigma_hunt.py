"""Sigma rule -> hunt PREFILTER queries, for backtesting a rule over stored events (`POST /v1/rules/test` on history, "run this rule as a hunt").

    from triagepilot.enrichment import sigma_to_hunt
    plan = sigma_to_hunt(rule_dict_or_yaml, now=utcnow(), window_days=7)
    if plan.ok:
        for q in plan.queries:           # triagepilot_schemas.HuntQuery, ready for the hunt executor (validate_hunt_query passes)
            candidates = run_hunt(q)     # narrows to the rule's event types (and exact host/user/ip/entity values when the rule has them)
        # then evaluate the rule itself over `candidates` (the backend's sigma_engine): the prefilter is NEVER the verdict

Why a prefilter and not a full translation: a `HuntQuery` is structured scope (event type, source, technique, host, user, ip, entity, plus free text); it cannot say
"CommandLine contains X AND Image endswith Y". So the compilation is deliberately conservative and LOSSLESS about what it keeps: every event the rule could match is
inside at least one query (never a narrower set than the rule), and `exact` is always False: the rule engine decides. Filters are added only where they cannot drop a match:
  * event types of the rule's logsource (one query per event type, because a HuntFilters has one `event_type`);
  * an exact host / user / ip / other-entity value when a selection tests that entity field with a plain value (no modifier, no wildcard), and the condition is a pure OR of
    selections (one query per selection mapping) or a single selection. Any other condition shape (`and`, `not`, `all of`, mixed) gets the event-type scope only.
The technique tag is NOT used as a filter: an event only carries a technique if enrichment labelled it, and a rule must also match unlabelled events.
Output is validated against the hunt contract (window, limit, at least one structured filter); a rule that cannot yield one is reported, not guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from triagepilot_schemas import HuntFilters, HuntQuery

from .sigma import FIELD_MAP, SUPPORTED_LOGSOURCES, SigmaValidation, _load, _lookup_logsource, validate_sigma

_ENTITY_FILTER = {"host": "host", "user": "user", "ip": "ip"}
_PLAIN = re.compile(r"^[^*?]+$")


@dataclass
class SigmaHunt:
    ok: bool
    queries: list[HuntQuery] = field(default_factory=list)
    exact: bool = False  # always False: the queries are a superset prefilter; evaluate the rule over their results
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    validation: SigmaValidation | None = None


def _selection_maps(det: dict[str, Any], name: str) -> list[dict[str, Any]] | None:
    """The mappings of one selection (a mapping, or a list of mappings OR-ed); None when it is a keyword list (no field scope)."""
    sel = det.get(name)
    if isinstance(sel, dict):
        return [sel]
    if isinstance(sel, list) and sel and all(isinstance(i, dict) for i in sel):
        return list(sel)
    return None


def _or_selection_names(det: dict[str, Any]) -> list[str] | None:
    """The selections of the condition when it is one name or a pure OR of names (or `1 of prefix*` / `any of them`); None for anything else."""
    cond = det.get("condition")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    if not isinstance(cond, str):
        return None
    names = [k for k in det if k not in ("condition", "timeframe")]
    c = cond.strip()
    if c in names:
        return [c]
    m = re.fullmatch(r"(?:1|any) of (them|[A-Za-z0-9_]+\*)", c, re.I)
    if m:
        pre = m.group(1)
        return names if pre.lower() == "them" else [n for n in names if n.startswith(pre[:-1])]
    parts = re.split(r"\s+or\s+", c, flags=re.I)
    if len(parts) > 1 and all(p in names for p in parts):
        return parts
    return None


def _entity_filters(mapping: dict[str, Any]) -> dict[str, str] | None:
    """Exact entity values this mapping requires (all of them must hold), or None if it uses anything that is not a plain equality on an entity field (then no value filter)."""
    out: dict[str, str] = {}
    for raw_key, val in mapping.items():
        key = str(raw_key)
        if "|" in key:  # any modifier (contains, startswith, re, ...) means not an exact value
            continue
        target = FIELD_MAP.get(key.lower())
        if not target or not target.startswith("entity:"):
            continue
        kind = target.split(":", 1)[1]
        if isinstance(val, str) and _PLAIN.match(val):
            slot = _ENTITY_FILTER.get(kind, "entity")
            if slot in out and out[slot] != val:
                return {}  # two different required values for one slot: do not guess, scope by event type only
            out[slot] = val
    return out


def _prefilters(det: dict[str, Any], names: list[str]) -> tuple[list[dict[str, str]], str | None]:
    """One entity-filter set per OR branch; if ANY branch cannot be narrowed the whole union cannot, so fall back to the event-type scope."""
    out: list[dict[str, str]] = []
    for name in names:
        maps = _selection_maps(det, name)
        if maps is None:  # a keyword selection has no field scope
            return [{}], f"selection {name} is a keyword search: event-type scope only"
        for m in maps:
            f = _entity_filters(m)
            if not f:
                return [{}], f"selection {name} has no exact entity value: event-type scope only"
            out.append(f)
    return out or [{}], None


def sigma_to_hunt(rule: Any, *, now: datetime, window_days: float = 7.0, limit: int = 200) -> SigmaHunt:
    """Compile a validated Sigma rule to hunt prefilter queries over the last `window_days` ending at `now`. Never raises on bad input."""
    v = validate_sigma(rule)
    if not v.ok:
        return SigmaHunt(ok=False, errors=list(v.errors), validation=v)
    doc, _ = _load(rule)
    assert doc is not None
    support = _lookup_logsource(v.logsource)
    if support is None or not support.event_types:  # validate_sigma already refuses this; kept so the contract is explicit
        return SigmaHunt(ok=False, errors=["the logsource is not served by any connector"], validation=v)
    det = doc.get("detection") or {}
    window_from = now - timedelta(days=window_days)
    base_filters: list[dict[str, str]] = [{}]
    notes: list[str] = []

    names = _or_selection_names(det)
    if names:
        base_filters, why = _prefilters(det, names)
        if why:
            notes.append(why)
    else:
        notes.append("condition is not a single selection or a pure OR of selections: event-type scope only")

    queries: list[HuntQuery] = []
    seen: set[tuple[Any, ...]] = set()
    for et in support.event_types:
        for f in base_filters:
            key = (et, tuple(sorted(f.items())))
            if key in seen:
                continue
            seen.add(key)
            queries.append(HuntQuery(filters=HuntFilters(event_type=et, **f), window_from=window_from, window_to=now, limit=limit))
    notes.append("the queries are a superset prefilter: evaluate the rule over their results (exact=False)")
    return SigmaHunt(ok=True, queries=queries, exact=False, notes=notes, validation=v)


__all__ = ["SUPPORTED_LOGSOURCES", "SigmaHunt", "sigma_to_hunt"]
