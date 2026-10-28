"""Per-component derivation: recorded inputs -> 0..100 value, or None when nothing was observed.

All functions are pure. "now" for freshness is the newest event time in the inputs, so the same
recorded inputs always reproduce the same score (FR-007).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from triagepilot_schemas import Entity, IntelObservation, NormalizedEvent, ScoreInputs

_SEVERITY_WORDS = {
    "critical": 100.0,
    "high": 80.0,
    "medium": 55.0,
    "moderate": 55.0,
    "low": 30.0,
    "informational": 10.0,
    "info": 10.0,
}
_LATERAL_TECHNIQUES = ("T1021", "T1570", "T1550", "T1210")
_TRUE = {"true", "yes", "1", "y"}


@dataclass
class Derived:
    value: float | None
    reason_codes: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)


# ------------------------------------------------------------------ helpers


_PARTS: dict[str, tuple[str, ...]] = {}


def _lookup(event: NormalizedEvent, name: str) -> Any:
    """Find a field by flat or dotted name across fields and extensions (None if absent)."""
    parts = _PARTS.get(name)
    if parts is None:
        parts = _PARTS[name] = tuple(name.split("."))
    for bag in (event.fields, event.extensions):
        if name in bag:
            return bag[name]
        if len(parts) == 1:  # a flat name that is not a key is simply absent
            continue
        cur: Any = bag
        ok = True
        for part in parts:
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok:
            return cur
    return None


def _first(event: NormalizedEvent, *names: str) -> Any:
    for n in names:
        v = _lookup(event, n)
        if v is not None:
            return v
    return None


def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int | float):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v.strip())
        except ValueError:
            return None
    return None


def _truthy(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, int | float):
        return bool(v)
    if isinstance(v, str):
        return v.strip().lower() in _TRUE
    return None


def _clamp(x: float) -> float:
    return max(0.0, min(100.0, x))


def _all_entities(inputs: ScoreInputs) -> list[Entity]:
    out = list(inputs.asset_context)
    for e in inputs.events:
        out.extend(e.entities)
    return out


def reference_time(inputs: ScoreInputs) -> datetime | None:
    return max((e.event_time for e in inputs.events), default=None)


def all_techniques(inputs: ScoreInputs) -> list[str]:
    seen: list[str] = []
    for e in inputs.events:
        for t in e.attack_techniques:
            if t not in seen:
                seen.append(t)
    return seen


def known_exploited(inputs: ScoreInputs) -> bool:
    for e in inputs.events:
        for n in ("known_exploited", "kev", "exploited_in_the_wild", "vulnerability.known_exploited"):
            if _truthy(_lookup(e, n)):
                return True
    return any(
        o.type == "cve" and o.summary and re.search(r"known.exploited|\bkev\b", o.summary, re.I)
        for o in inputs.intel_matches
    )


def max_asset_criticality(inputs: ScoreInputs) -> float | None:
    vals = [e.criticality for e in _all_entities(inputs) if e.criticality is not None]
    return float(max(vals)) if vals else None


def has_privileged_identity(inputs: ScoreInputs) -> bool:
    for ent in _all_entities(inputs):
        if ent.kind == "user" and any(lbl.lower() in {"privileged", "admin", "domain_admin"} for lbl in ent.labels):
            return True
    return any(_truthy(_first(e, "privileged_user", "user.privileged", "privileged")) for e in inputs.events)


# ------------------------------------------------------------------ components


def source_severity(inputs: ScoreInputs) -> Derived:
    best: tuple[float, str, str] | None = None
    for ev in inputs.events:
        candidates: list[tuple[float, str]] = []
        sn = ev.severity_native
        if sn is not None:
            word = _SEVERITY_WORDS.get(str(sn).strip().lower())
            if word is not None:
                candidates.append((word, f"native_{str(sn).strip().lower()}"))
            else:
                n = _num(sn)
                if n is not None:
                    # Wazuh rule levels are 0-15; anything larger is taken as already 0-100.
                    v = n / 15.0 * 100.0 if n <= 15 else n
                    candidates.append((_clamp(v), "native_numeric"))
        lvl = _num(_first(ev, "rule.level", "rule_level", "level"))
        if lvl is not None:
            candidates.append((_clamp(lvl / 15.0 * 100.0), "rule_level"))
        rs = _num(_first(ev, "risk_score", "source_risk_score", "event.risk_score", "kibana.alert.risk_score"))
        if rs is not None:
            candidates.append((_clamp(rs), "source_risk_score"))
        conf = _num(_first(ev, "rule_confidence", "rule.confidence"))
        if conf is not None:
            candidates.append((_clamp(conf * 100.0 if conf <= 1 else conf), "rule_confidence"))
        for v, code in candidates:
            if best is None or v > best[0]:
                best = (v, code, ev.id)
    if best is None:
        return Derived(None)
    return Derived(round(best[0], 2), [f"source_severity:{best[1]}"], [best[2]])


def asset_criticality(inputs: ScoreInputs) -> Derived:
    crit = max_asset_criticality(inputs)
    reasons: list[str] = []
    labels = {lbl.lower() for e in _all_entities(inputs) for lbl in e.labels}
    value = crit
    if value is not None:
        reasons.append(f"asset_criticality:{int(value)}")
    if "crown_jewel" in labels:
        value = max(value or 0.0, 90.0)
        reasons.append("asset_label:crown_jewel")
    if labels & {"internet_facing", "public"} and value is not None:
        value = _clamp(value + 5.0)
        reasons.append("asset_label:internet_facing")
    if value is None:
        return Derived(None)
    return Derived(round(value, 2), reasons, [e.id for e in inputs.events][:5])


def exploitability(inputs: ScoreInputs) -> Derived:
    reasons: list[str] = []
    value: float | None = None
    ev_ids: list[str] = []
    for ev in inputs.events:
        cvss = _num(_first(ev, "cvss", "cvss_score", "cvss_base_score", "vulnerability.score.base"))
        if cvss is not None:
            v = _clamp(cvss * 10.0)
            if value is None or v > value:
                value = v
            reasons.append(f"cvss:{cvss:g}")
            ev_ids.append(ev.id)
        if _truthy(_first(ev, "exploit_available", "exploit_public")):
            value = max(value or 0.0, 75.0)
            reasons.append("exploit_available")
            ev_ids.append(ev.id)
        if _truthy(_first(ev, "patch_available")) is False:
            value = max(value or 0.0, 60.0)
            reasons.append("unpatched")
            ev_ids.append(ev.id)
    if known_exploited(inputs):
        value = max(value or 0.0, 95.0)
        reasons.append("known_exploited")
        ev_ids.extend(e.id for e in inputs.events)
    if value is None:
        return Derived(None)
    return Derived(round(value, 2), _dedupe(reasons), _dedupe(ev_ids)[:5])


def threat_intel_confidence(inputs: ScoreInputs) -> Derived:
    ref = reference_time(inputs)
    valid: list[tuple[float, IntelObservation]] = []
    reasons: list[str] = []
    for o in inputs.intel_matches:
        if o.type == "technique":  # ATT&CK references are context, not reputation
            continue
        if o.expiry is not None and ref is not None and _aware(o.expiry) < _aware(ref):
            reasons.append(f"intel_expired:{o.indicator}")
            continue
        valid.append((o.confidence * 100.0 * _freshness(o, ref), o))
    if not valid:
        return Derived(None, [r for r in reasons if r])
    top = max(v for v, _ in valid)
    sources = {o.source for _, o in valid}
    if len(sources) >= 2:
        top = _clamp(top + 10.0)
        reasons.append("intel_corroborated")
    reasons.append(f"intel_matches:{len(valid)}")
    return Derived(round(top, 2), reasons)


def behavioral_anomaly(inputs: ScoreInputs) -> Derived:
    best: float | None = None
    ev_ids: list[str] = []
    for ev in inputs.events:
        a = _num(_first(ev, "anomaly_score", "behavior.anomaly_score", "ml.anomaly_score"))
        if a is not None:
            v = _clamp(a * 100.0 if a <= 1 else a)
            if best is None or v > best:
                best = v
            ev_ids.append(ev.id)
    if best is not None:
        return Derived(round(best, 2), ["anomaly_score_reported"], _dedupe(ev_ids)[:5])
    techs = all_techniques(inputs)
    if techs:
        v = min(90.0, 35.0 + 15.0 * len(techs))
        ids = [e.id for e in inputs.events if e.attack_techniques][:5]
        return Derived(v, [f"attack_techniques_mapped:{len(techs)}"], ids)
    return Derived(None)


def exposure_scope(inputs: ScoreInputs) -> Derived:
    hosts = {e.value for e in _all_entities(inputs) if e.kind == "host"}
    reasons: list[str] = []
    value: float | None = None
    if hosts:
        n = len(hosts)
        value = 20.0 if n == 1 else 40.0 if n == 2 else 60.0 if n <= 5 else 80.0
        reasons.append(f"affected_hosts:{n}")
    labels = {lbl.lower() for e in _all_entities(inputs) for lbl in e.labels}
    if labels & {"internet_facing", "public"} or any(
        _truthy(_first(ev, "internet_facing", "public_facing")) for ev in inputs.events
    ):
        value = _clamp((value or 0.0) + 20.0)
        reasons.append("internet_facing")
    if any(t.startswith(_LATERAL_TECHNIQUES) for t in all_techniques(inputs)):
        value = _clamp((value or 0.0) + 25.0)
        reasons.append("lateral_movement")
    if value is None:
        return Derived(None)
    return Derived(round(value, 2), reasons, [e.id for e in inputs.events][:5])


def identity_risk(inputs: ScoreInputs) -> Derived:
    has_user = any(e.kind == "user" for e in _all_entities(inputs))
    reasons: list[str] = []
    value: float | None = None
    ev_ids: list[str] = []

    def bump(base: float, code: str, ev_id: str | None = None) -> None:
        nonlocal value
        value = _clamp(max(value or 0.0, base))
        reasons.append(code)
        if ev_id:
            ev_ids.append(ev_id)

    if has_user:
        value = 20.0
        reasons.append("identity_present")
    if has_privileged_identity(inputs):
        bump(75.0, "privileged_identity")
    for ev in inputs.events:
        if _truthy(_first(ev, "impossible_travel")):
            bump(85.0, "impossible_travel", ev.id)
        if _truthy(_first(ev, "mfa_enabled", "mfa")) is False:
            bump(65.0, "mfa_not_enforced", ev.id)
        fails = _num(_first(ev, "failed_auth_count", "failed_logins"))
        if fails is not None and fails >= 5:
            bump(70.0, "repeated_auth_failures", ev.id)
        if ev.event_type in {"auth_success_after_failures", "unusual_authentication"}:
            bump(70.0, f"event:{ev.event_type}", ev.id)
    if value is None:
        return Derived(None)
    if has_privileged_identity(inputs) and value < 75.0:
        value = 75.0
    return Derived(round(value, 2), _dedupe(reasons), _dedupe(ev_ids)[:5])


COMPONENTS = {
    "source_severity": source_severity,
    "asset_criticality": asset_criticality,
    "exploitability": exploitability,
    "threat_intel_confidence": threat_intel_confidence,
    "behavioral_anomaly": behavioral_anomaly,
    "exposure_scope": exposure_scope,
    "identity_risk": identity_risk,
}


# ------------------------------------------------------------------ misc


def _dedupe(xs: list[str]) -> list[str]:
    seen: dict[str, None] = {}
    for x in xs:
        seen.setdefault(x, None)
    return list(seen)


def _aware(dt: datetime) -> datetime:
    from datetime import UTC

    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _freshness(o: IntelObservation, ref: datetime | None) -> float:
    if o.last_seen is None or ref is None:
        return 0.8
    age_days = (_aware(ref) - _aware(o.last_seen)).days
    if age_days <= 30:
        return 1.0
    if age_days <= 180:
        return 0.85
    if age_days <= 365:
        return 0.7
    return 0.5
