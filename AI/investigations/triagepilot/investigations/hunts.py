"""Hunt suggestions (Phase 2, spec 4.12 / FR-018): deterministic templates, optionally model-ranked. PROPOSALS ONLY.

A suggestion is a validated `HuntQuery` the analyst may run; nothing here executes anything. Suggestions come from
(1) per-technique / per-tactic templates for the techniques a tenant recently saw, and (2) entity pivots for hosts, users
and IPs that recur across the tenant's high-priority alerts. Every query satisfies the contract: a structured filter is
always present (text only narrows within it), the window is at most 30 days, and the limit is at most 500.

Privacy: the optional model ranking is shown ONLY static template titles and technique ids, never entity values from the
tenant's alerts; entity pivots stay in deterministic order. The model can reorder, never edit or add queries.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from triagepilot.enrichment import TECHNIQUES, tactics_of
from triagepilot.model_gateway import (
    DETERMINISTIC_MODEL,
    POLICY_DETERMINISTIC,
    LLMRequest,
    ModelGateway,
    ProviderError,
)
from triagepilot.model_gateway.safety import find_injection
from triagepilot_schemas import AlertSummary, HuntFilters, HuntQuery, HuntSuggestion, ModelUsage, Provenance

from .parsing import OutputInvalid, extract_json

MAX_WINDOW = timedelta(days=30)
MAX_LIMIT = 500
MAX_TEXT = 256
_PRIORITY_WEIGHT = {"critical": 8.0, "high": 5.0, "medium": 3.0, "low": 1.0, "informational": 0.5}
_CTRL = re.compile(r"[\x00-\x1f\x7f]")

# prefix -> template. The longest matching prefix wins (T1059.001 beats T1059). Windows are in days.
_TEMPLATES: dict[str, dict[str, Any]] = {
    "T1059.001": {"title": "Encoded or download-cradle PowerShell across all hosts", "group_by": "host", "days": 7, "text": "encoded",
                  "why": "PowerShell with encoded commands or download cradles is a common execution and staging pattern; this shows every host that ran it."},
    "T1059": {"title": "Script interpreter execution across hosts", "group_by": "host", "days": 7,
              "why": "Shells and scripting engines are abused to run commands; look for hosts and parents that are unusual."},
    "T1110": {"title": "Authentication failures grouped by source IP", "group_by": "ip", "days": 7,
              "why": "Brute-force and spraying show up as many failures from few sources; check whether any source later succeeded."},
    "T1078": {"title": "Valid-account use grouped by user", "group_by": "user", "days": 7,
              "why": "Stolen credentials look like normal logons; compare each account's sign-ins for new places, times and hosts."},
    "T1566": {"title": "Phishing-linked activity grouped by user", "group_by": "user", "days": 14,
              "why": "Find every user who touched the same phishing link or attachment, not only the one who reported it."},
    "T1021": {"title": "Remote-service logons across hosts", "group_by": "host", "days": 7,
              "why": "Lateral movement uses RDP, SMB and WinRM; a chain of hosts reached by one account is the signal."},
    "T1003": {"title": "Credential-dumping activity by host", "group_by": "host", "days": 7, "text": "lsass",
              "why": "Hosts where credential material was accessed; every account that logged on there should be treated as exposed."},
    "T1190": {"title": "Exploitation of public-facing services by source IP", "group_by": "ip", "days": 7,
              "why": "Internet-facing exploitation attempts; see which sources hit which services and whether any succeeded."},
    "T1071": {"title": "Command-and-control style traffic by destination", "group_by": "ip", "days": 7,
              "why": "Regular outbound connections to a small set of destinations; find other hosts talking to the same ones."},
    "T1105": {"title": "Tool and payload downloads by host", "group_by": "host", "days": 7,
              "why": "Hosts that pulled tools onto themselves; follow with execution and persistence on the same hosts."},
    "T1486": {"title": "Ransomware precursors and impact", "group_by": "host", "days": 14,
              "why": "Encryption and recovery-inhibition events; establish patient zero and the spread."},
    "T1490": {"title": "Backup and recovery tampering by host", "group_by": "host", "days": 14,
              "why": "Shadow-copy and backup deletion usually precedes encryption; treat any hit as urgent."},
    "T1070": {"title": "Log clearing or tampering by host", "group_by": "host", "days": 30,
              "why": "Missing or cleared logs hide activity; check what else happened on these hosts just before."},
    "T1562": {"title": "Security tooling or logging disabled by host", "group_by": "host", "days": 30,
              "why": "Defenses switched off are often followed by the main action; look at the minutes after."},
    "T1611": {"title": "Container escape attempts by host", "group_by": "host", "days": 30,
              "why": "A container reaching its host is a boundary break; check for new roles or credentials afterwards."},
    "T1098": {"title": "Account and role manipulation by user", "group_by": "user", "days": 30,
              "why": "Role grants and key changes widen access quietly; review who changed what, especially cluster-wide roles."},
    "T1530": {"title": "Cloud storage reads grouped by user", "group_by": "user", "days": 14,
              "why": "Who read which buckets, and whether any reader is outside their usual scope or organisation."},
    "T1041": {"title": "Possible exfiltration over existing channels by destination", "group_by": "ip", "days": 14,
              "why": "Large or unusual outbound transfers on established channels."},
    "T1048": {"title": "Possible exfiltration over alternative protocols by destination", "group_by": "ip", "days": 14,
              "why": "Data leaving over protocols not normally used for it."},
    "T1567": {"title": "Possible exfiltration to web services by user", "group_by": "user", "days": 14,
              "why": "Uploads to external web services; compare against normal business use."},
    "T1053": {"title": "Scheduled-task persistence by host", "group_by": "host", "days": 14,
              "why": "New scheduled tasks are a common persistence mechanism; check creators and command lines."},
    "T1547": {"title": "Autostart persistence by host", "group_by": "host", "days": 14,
              "why": "New run keys and startup entries; compare against software that should be installed."},
    "T1136": {"title": "New account creation by host", "group_by": "host", "days": 14,
              "why": "Unexpected new accounts are a persistence signal; confirm each with its owner."},
}
_TACTIC_GROUP = {"initial-access": "ip", "command-and-control": "ip", "exfiltration": "ip", "reconnaissance": "ip", "credential-access": "user"}


# ------------------------------------------------------------------ validation


def validate_hunt_query(q: HuntQuery) -> list[str]:
    """Problems with a hunt query against the contract (empty list = valid)."""
    problems: list[str] = []
    span = q.window_to - q.window_from
    if span <= timedelta(0):
        problems.append("window_to must be after window_from")
    if span > MAX_WINDOW:
        problems.append(f"window of {span.days} days exceeds the {MAX_WINDOW.days}-day maximum")
    if not 1 <= q.limit <= MAX_LIMIT:
        problems.append(f"limit must be between 1 and {MAX_LIMIT}")
    if not any(v for v in q.filters.model_dump().values()):
        problems.append("at least one structured filter is required (text is not a scope)")
    if q.text is not None and len(q.text) > MAX_TEXT:
        problems.append("text is too long")
    return problems


# ------------------------------------------------------------------ helpers


def _clean(value: Any) -> str | None:
    """An entity value safe to place in a query/title, or None to skip the pivot."""
    if not isinstance(value, str):
        return None
    # An exact-match filter on a value we had to alter would query something else, so reject rather than repair.
    if not value or value != value.strip() or _CTRL.search(value) or len(value) > 200 or "{{" in value or find_injection(value):
        return None
    return value


_ALIAS_KEYS: dict[str, str] | None = None


def _alias_keys() -> dict[str, str]:
    """current ATT&CK id -> template key, for template keys the loaded release revoked (T1562 -> T1685). Derived from triagepilot.enrichment.resolve() on first use; no table is kept here."""
    global _ALIAS_KEYS
    if _ALIAS_KEYS is None:
        from triagepilot.enrichment import resolve

        _ALIAS_KEYS = {r.current_id: k for k in _TEMPLATES if (r := resolve(k)).status == "revoked" and r.current_id}
    return _ALIAS_KEYS


def _template_for(technique: str) -> tuple[str, dict[str, Any]] | None:
    t = technique.upper()
    parts = t.split(".")
    for key in (t, parts[0]):
        if key in _TEMPLATES:
            return key, _TEMPLATES[key]
    for cand in (t, parts[0]):  # an id of the current release that replaced a revoked template key
        key = _alias_keys().get(cand)
        if key is not None:
            return key, _TEMPLATES[key]
    return None


def _query(now: datetime, days: float, *, filters: HuntFilters, group_by: str, text: str | None = None) -> HuntQuery:
    return HuntQuery(
        filters=filters, text=text, window_from=now - timedelta(days=days), window_to=now,
        group_by=group_by, limit=200,  # type: ignore[arg-type]
    )


def _technique_suggestion(tech: str, now: datetime, score: float, based_on: list[str]) -> tuple[float, HuntSuggestion, dict[str, str]] | None:
    info = TECHNIQUES.get(tech) or TECHNIQUES.get(tech.split(".")[0])
    if info is None and _template_for(tech) is None:
        return None
    found = _template_for(tech)
    if found:
        key, tpl = found
        title, why, days, group_by, text = tpl["title"], tpl["why"], tpl["days"], tpl["group_by"], tpl.get("text")
        # keep the specific technique asked about (the id the events carry), not the template's key: a template written for a revoked id also serves its replacement
        focus = tech
    else:
        tactics = tactics_of(tech)
        group_by = next((_TACTIC_GROUP[x] for x in tactics if x in _TACTIC_GROUP), "host")
        title = f"Activity for {tech} ({info.name if info else tech}) across the environment"
        why = f"{tech} was seen recently; look for the same behaviour on other assets" + (f" ({', '.join(tactics)})." if tactics else ".")
        days, text, focus = 7, None, tech
    q = _query(now, days, filters=HuntFilters(technique=focus), group_by=group_by, text=text)
    sug = HuntSuggestion(title=title, rationale=why, query=q, techniques=[focus], based_on=based_on[:20], provenance=Provenance.GENERATED)
    return score, sug, {"key": f"tech:{focus}", "technique": focus}


def _pivot_suggestions(alerts: list[AlertSummary], now: datetime) -> list[tuple[float, HuntSuggestion, dict[str, str]]]:
    buckets: dict[tuple[str, str], list[AlertSummary]] = {}
    for a in alerts:
        pe = a.primary_entity
        if pe is None or a.priority.value not in ("critical", "high"):
            continue
        value = _clean(pe.value)
        if value is None:
            continue
        buckets.setdefault((pe.kind, value), []).append(a)
    out = []
    for (kind, value), group in buckets.items():
        if len(group) < 2:
            continue
        flt = {"host": "host", "user": "user", "ip": "ip"}.get(kind, "entity")
        q = _query(now, 2, filters=HuntFilters(**{flt: value}), group_by="event_type")
        title = f"Everything seen on {kind} {value} in the last 48 hours"
        why = f"{len(group)} high-priority alerts share this {kind}; see the surrounding activity in one place."
        score = sum(_PRIORITY_WEIGHT.get(a.priority.value, 1.0) for a in group) * 1.1
        out.append((score, HuntSuggestion(title=title, rationale=why, query=q, techniques=sorted({t for a in group for t in a.attack_techniques})[:8],
                                          based_on=[a.id for a in group][:20], provenance=Provenance.GENERATED), {"key": f"pivot:{kind}:{value}"}))
    return out


# ------------------------------------------------------------------ entry point


def suggest_hunts(
    recent_techniques: list[str],
    recent_alerts: list[AlertSummary],
    *,
    now: datetime | None = None,
    max_suggestions: int = 8,
    gateway: ModelGateway | None = None,
    policy: str = POLICY_DETERMINISTIC,
) -> list[HuntSuggestion]:
    """HuntSuggester protocol. Deterministic by default; `gateway` + a non-deterministic `policy` adds model ranking."""
    return suggest_hunts_detailed(recent_techniques, recent_alerts, now=now, max_suggestions=max_suggestions, gateway=gateway, policy=policy)[0]


def suggest_hunts_detailed(
    recent_techniques: list[str],
    recent_alerts: list[AlertSummary],
    *,
    now: datetime | None = None,
    max_suggestions: int = 8,
    gateway: ModelGateway | None = None,
    policy: str = POLICY_DETERMINISTIC,
) -> tuple[list[HuntSuggestion], list[ModelUsage]]:
    """`suggest_hunts` plus the model usage it incurred, for metering (like `narrate_report_detailed`).

    `usage` is empty when no model was called (deterministic policy, no gateway, or fewer than two rankable templates).
    A model call that was made is always reported, even if its answer was unusable and the deterministic order was kept,
    and a gateway fallback or failure is reported as a degraded deterministic row with a sanitized reason."""
    if now is None:
        seen = [a.last_seen for a in recent_alerts if a.last_seen]
        now = max(seen) if seen else datetime.now(UTC)
    now = now if now.tzinfo else now.replace(tzinfo=UTC)

    # score techniques from the alerts that carry them, plus any extra recent techniques at a low base score
    tech_alerts: dict[str, list[AlertSummary]] = {}
    for a in recent_alerts:
        for t in a.attack_techniques:
            tech_alerts.setdefault(t.upper(), []).append(a)
    scores: dict[str, float] = {t: sum(_PRIORITY_WEIGHT.get(a.priority.value, 1.0) for a in als) for t, als in tech_alerts.items()}
    for t in recent_techniques:
        scores.setdefault(t.upper(), 0.5)

    cands: list[tuple[float, HuntSuggestion, dict[str, str]]] = []
    for tech, sc in scores.items():
        built = _technique_suggestion(tech, now, sc, [*(a.id for a in tech_alerts.get(tech, [])), tech])
        if built:
            cands.append(built)
    cands += _pivot_suggestions(recent_alerts, now)

    # de-duplicate identical queries (a parent and its sub-technique can resolve to the same template)
    uniq: dict[str, tuple[float, HuntSuggestion, dict[str, str]]] = {}
    for sc, sug, meta in cands:
        fp = sug.query.model_dump_json(exclude={"window_from", "window_to"}) + sug.title
        prev = uniq.get(fp)
        if prev is None or sc > prev[0]:
            uniq[fp] = (sc, sug, meta)
    ranked = sorted(uniq.values(), key=lambda c: (-c[0], c[1].title))

    usage: list[ModelUsage] = []
    ranked = _model_rank(ranked, gateway, policy, usage)
    out = [s for _, s, _ in ranked if not validate_hunt_query(s.query)]  # never emit an invalid query
    return out[: max(0, max_suggestions)], usage


def _model_rank(ranked: list[tuple[float, HuntSuggestion, dict[str, str]]], gateway: ModelGateway | None, policy: str, usage: list[ModelUsage]):
    """Optionally let a model REORDER the technique-template suggestions. It sees static titles only and cannot edit or
    add queries; any invalid answer leaves the deterministic order untouched."""
    if gateway is None or policy == POLICY_DETERMINISTIC:
        return ranked
    idx = [i for i, (_, _, m) in enumerate(ranked) if m["key"].startswith("tech:")]
    if len(idx) < 2:
        return ranked
    items = [{"i": n, "technique": ranked[i][2]["technique"], "title": ranked[i][1].title} for n, i in enumerate(idx)]
    req = LLMRequest(
        task="rank", max_tokens=400,
        system="You order threat-hunt templates by investigative value for a SOC. You only reorder; you never add or change items. "
               "Reply with a single JSON object {\"order\": [<item index>, ...]} containing each index exactly once.",
        prompt=f"Items (static templates, no customer data):\n{json.dumps(items)}\nReturn the JSON order, most valuable first.",
        payload={"items": items},
    )
    try:
        res = gateway.complete(req, policy=policy)
    except ProviderError as e:  # the gateway message lists provider:category pairs only, never provider text or key material
        usage.extend([*e.failed_usage, ModelUsage(provider="deterministic", model=DETERMINISTIC_MODEL, cost_usd=0.0, degraded=True, reason=str(e)[:200])])
        return ranked
    usage.extend(res.failed_usage)
    try:
        order = extract_json(res.response.text)
        order = order.get("order") if isinstance(order, dict) else None
        if not isinstance(order, list) or sorted(order) != list(range(len(idx))):
            raise OutputInvalid("order must be a permutation of the item indices")
    except (OutputInvalid, TypeError):
        # the call happened and may have cost money, but its answer was discarded: metered, and marked as not used
        usage.append(res.usage.model_copy(update={"degraded": True, "reason": "ranking_answer_unusable"}))
        return ranked
    usage.append(res.usage)
    slots = [ranked[i] for i in idx]
    reordered = [slots[o] for o in order]
    out = list(ranked)
    for pos, item in zip(idx, reordered, strict=True):
        out[pos] = item
    return out


def template_summary() -> dict[str, Any]:
    """What the suggester is built on, for the eval report's calibration notes."""
    days = sorted({t["days"] for t in _TEMPLATES.values()})
    return {
        "technique_templates": len(_TEMPLATES), "window_days_used": days, "pivot_window_hours": 48, "default_limit": 200,
        "priority_weights": dict(_PRIORITY_WEIGHT),
    }
