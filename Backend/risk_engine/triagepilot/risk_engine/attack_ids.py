"""ATT&CK identifiers as the loaded ATT&CK release defines them, through `triagepilot.enrichment.resolve()` (built only from the STIX bundle's revoked-by chains: no table is kept here).

Used by risk-policy-1.5 and chain-policy-1.1. Older policy versions never call this module, so scores computed with them reproduce unchanged.
`triagepilot.enrichment` is imported on first use (the first resolve() loads the bundle, ~3 s), never at import time.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

# unknown / deprecated ids cannot be placed on the current matrix: a score that depends on them must say so instead of scoring silently
UNRESOLVED = ("unknown", "deprecated")


@lru_cache(maxsize=8192)
def technique_status(technique_id: str) -> str:
    from triagepilot.enrichment import resolve

    return resolve(technique_id).status


def aliases(technique_id: str) -> list[str]:
    """The id as written plus, when the release revoked it, the id that replaced it (an event may carry either, depending on the sensor's rule pack).
    Raises for an unknown/deprecated id: a policy must not be built on an id the release cannot place."""
    from triagepilot.enrichment import resolve

    r = resolve(technique_id)
    if r.status in UNRESOLVED:
        raise ValueError(f"policy references {technique_id!r}, which the loaded ATT&CK release reports as {r.status}")
    return [technique_id] if r.status == "current" or not r.current_id else [technique_id, r.current_id]


def with_current_technique_ids(rule: dict[str, Any]) -> dict[str, Any]:
    """A copy of a rule in which every `technique` that was revoked also matches its replacement (rewritten as an any_of over the aliases; sub-rules in any_of / all_of too)."""
    out = dict(rule)
    for key in ("any_of", "all_of"):
        if key in out:
            out[key] = [with_current_technique_ids(s) for s in out[key]]
    if "technique" in out:
        ids = aliases(out["technique"])
        if len(ids) > 1:
            if "any_of" in out:
                raise NotImplementedError("a rule that combines `technique` with its own any_of cannot be expanded without changing its meaning; split the rule")
            out.pop("technique")
            out["any_of"] = [{"technique": i} for i in ids]
    return out
