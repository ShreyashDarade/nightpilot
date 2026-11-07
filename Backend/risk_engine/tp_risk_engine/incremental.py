"""Incremental alert scoring: O(1) work per NEW event instead of O(n) per rescore.

`score(inputs, policy)` is a function of a handful of aggregates over the alert's events (a maximum, a set, an ordered first-5 list, "did any event match this
rule"). `AlertScoreState` keeps exactly those aggregates, so a new occurrence of an alert costs one pass over THAT event (its fields and the forced rules that have not
matched yet), and producing the score costs O(components + rules + intel matches), independent of how many occurrences the alert already has. `engine.score` is
implemented on top of this class (a fresh state fed every event), so there is ONE implementation; `components.COMPONENTS` and `rules.rule_matches` remain the readable
reference definitions and the tests prove the two bit-identical (every ScoreResult field except nothing, `computed_at` aside).

Contract for callers (the backend keeps one state per alert, e.g. serialised with `to_dict()` beside the alert row):
  * feed events in the order they should count: `add_event` is exact for that SEQUENCE. A late event with an earlier timestamp is simply appended; the score, priority and
    completeness do not depend on order, only tie-breaks inside reason codes and which evidence ids are cited first do, which is the same as rescoring the list in that order.
  * the state is bound to the policy's rules (a rule that has matched stays matched): `score(policy=...)` raises `PolicyMismatch` if the policy's rules differ (a tenant enabled a
    rule pack, say); rebuild the state from the alert's events with `AlertScoreState.from_events(...)` then.
  * `asset_context` and `intel_matches` are NOT part of the state: pass the current ones to `score()`; they are small and may change between calls.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from triagepilot_schemas import (
    Entity,
    IntelObservation,
    NormalizedEvent,
    Priority,
    ScoreComponent,
    ScorePolicy,
    ScoreResult,
)

from . import components as C
from .attack_ids import UNRESOLVED, technique_status
from .components import Derived, _clamp, _dedupe, _first, _num, _truthy
from .policy import DEFAULT_POLICY, priority_rank, resolves_techniques
from .rules import _EVENT_KEYS, _event_matches, validate_dampening, validate_rule
from .spray import SprayAgg

LOW_COMPLETENESS = 0.6
_PRIV_LABELS = {"privileged", "admin", "domain_admin"}
_INTERNET_LABELS = {"internet_facing", "public"}
_KEEP_IDS = 5  # first event ids kept: the evidence lists cite at most 5, and when exploitability needs "the first events" after its own ids, at most 5 - len(own) are missing and the first 5 contain them
_AUTH_EVENTS = {"auth_success_after_failures", "unusual_authentication"}


class PolicyMismatch(ValueError):
    """The state was built for different rules than the policy now passed to `score`."""


_FP: dict[int, tuple[ScorePolicy, str]] = {}


def policy_fingerprint(policy: ScorePolicy) -> str:
    """A hash of the rules that the state's per-event flags depend on (forced rules and dampening rules; weights and thresholds do not matter to the state)."""
    hit = _FP.get(id(policy))
    if hit is not None and hit[0] is policy:
        return hit[1]
    fp = hashlib.sha256(json.dumps([policy.min_priority_rules, policy.dampening_rules], sort_keys=True, default=str).encode()).hexdigest()[:16]
    if len(_FP) > 256:
        _FP.clear()
    _FP[id(policy)] = (policy, fp)
    return fp


def _rule_plan(policy: ScorePolicy) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Per forced rule: its definition, validity, and which event-level parts it has (computed once per state, not per event)."""
    forced = []
    for rule in policy.min_priority_rules:
        bad = bool(validate_rule(rule))
        forced.append({"rule": rule, "bad": bad, "event_level": (not bad) and any(k in rule for k in _EVENT_KEYS - {"unless_any_field"}),
                       "all_of": list(rule.get("all_of") or []) if not bad else [], "spray": rule.get("auth_spray") if not bad else None})
    damp = [{"rule": r, "bad": bool(validate_dampening(r))} for r in policy.dampening_rules]
    return forced, damp


@dataclass
class AlertScoreState:
    policy_fp: str = ""
    n_events: int = 0
    first_ids: list[str] = field(default_factory=list)
    ref_time: datetime | None = None
    # entities of the events (asset_context is combined at score time)
    max_crit: float | None = None
    host_values: set[str] = field(default_factory=set)
    labels: set[str] = field(default_factory=set)  # only the labels the components look at, lowercased
    has_user: bool = False
    priv_label_user: bool = False
    # source_severity: (value, code, event id)
    sev_best: tuple[float, str, str] | None = None
    # exploitability
    exp_value: float | None = None
    exp_reasons: list[str] = field(default_factory=list)  # unique, first-seen order
    exp_ids: list[str] = field(default_factory=list)  # unique, first 5
    kev_event: bool = False
    # behavioural anomaly
    anom_best: float | None = None
    anom_ids: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)  # unique, first-seen order
    tech_event_ids: list[str] = field(default_factory=list)  # first 5 events that carry techniques
    # exposure
    internet_event: bool = False
    # identity
    priv_field: bool = False
    id_max: float = 0.0
    id_reasons: list[str] = field(default_factory=list)  # unique, first-seen order (per-event bumps only)
    id_ids: list[str] = field(default_factory=list)  # unique, first 5
    # forced / dampening rule flags (parallel to the policy's lists)
    ev_flags: list[bool] = field(default_factory=list)
    allof_flags: list[list[bool]] = field(default_factory=list)
    damp_all: list[bool] = field(default_factory=list)
    spray: list[SprayAgg | None] = field(default_factory=list)  # parallel to the policy's forced rules: bounded aggregates for an `auth_spray` rule (None for the others)
    _plan: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = field(default=None, repr=False, compare=False)

    # ------------------------------------------------------------------ construction
    @classmethod
    def new(cls, policy: ScorePolicy | None = None) -> AlertScoreState:
        policy = policy or DEFAULT_POLICY
        st = cls(policy_fp=policy_fingerprint(policy))
        st._plan = _rule_plan(policy)
        forced, damp = st._plan
        st.ev_flags = [False] * len(forced)
        st.allof_flags = [[False] * len(f["all_of"]) for f in forced]
        st.damp_all = [True] * len(damp)
        st.spray = [SprayAgg(f["spray"]) if f["spray"] is not None else None for f in forced]
        return st

    @classmethod
    def from_events(cls, events: list[NormalizedEvent], policy: ScorePolicy | None = None) -> AlertScoreState:
        st = cls.new(policy)
        for ev in events:
            st.add_event(ev, policy)
        return st

    # ------------------------------------------------------------------ one event
    def add_event(self, ev: NormalizedEvent, policy: ScorePolicy | None = None) -> None:
        """Fold one event into the aggregates: O(fields of this event + forced rules not matched yet), independent of how many events came before."""
        if self._plan is None:  # restored from a dict: rebuild the (cheap) per-rule plan
            self._plan = _rule_plan(policy or DEFAULT_POLICY)
        if policy is not None and policy_fingerprint(policy) != self.policy_fp:
            raise PolicyMismatch("alert score state was built for different rules")
        forced, damp = self._plan
        self.n_events += 1
        if len(self.first_ids) < _KEEP_IDS:
            self.first_ids.append(ev.id)
        if self.ref_time is None or ev.event_time > self.ref_time:
            self.ref_time = ev.event_time

        for ent in ev.entities:
            self._entity(ent)
        et = ev.event_type
        techs = ev.attack_techniques
        if techs:
            if len(self.tech_event_ids) < 5:
                self.tech_event_ids.append(ev.id)
            for t in techs:
                if t not in self.techniques:
                    self.techniques.append(t)

        # ---- source severity (candidates in the same order as components.source_severity)
        sn = ev.severity_native
        if sn is not None:
            word = C._SEVERITY_WORDS.get(str(sn).strip().lower())
            if word is not None:
                self._sev(word, f"native_{str(sn).strip().lower()}", ev.id)
            else:
                n = _num(sn)
                if n is not None:
                    v = n / 15.0 * 100.0 if n <= 15 else n
                    self._sev(_clamp(v), "native_numeric", ev.id)
        lvl = _num(_first(ev, "rule.level", "rule_level", "level"))
        if lvl is not None:
            self._sev(_clamp(lvl / 15.0 * 100.0), "rule_level", ev.id)
        rs = _num(_first(ev, "risk_score", "source_risk_score", "event.risk_score", "kibana.alert.risk_score"))
        if rs is not None:
            self._sev(_clamp(rs), "source_risk_score", ev.id)
        conf = _num(_first(ev, "rule_confidence", "rule.confidence"))
        if conf is not None:
            self._sev(_clamp(conf * 100.0 if conf <= 1 else conf), "rule_confidence", ev.id)

        # ---- exploitability
        cvss = _num(_first(ev, "cvss", "cvss_score", "cvss_base_score", "vulnerability.score.base"))
        if cvss is not None:
            v = _clamp(cvss * 10.0)
            if self.exp_value is None or v > self.exp_value:
                self.exp_value = v
            self._exp_reason(f"cvss:{cvss:g}", ev.id)
        if _truthy(_first(ev, "exploit_available", "exploit_public")):
            self.exp_value = max(self.exp_value or 0.0, 75.0)
            self._exp_reason("exploit_available", ev.id)
        if _truthy(_first(ev, "patch_available")) is False:
            self.exp_value = max(self.exp_value or 0.0, 60.0)
            self._exp_reason("unpatched", ev.id)
        if not self.kev_event:
            for n in ("known_exploited", "kev", "exploited_in_the_wild", "vulnerability.known_exploited"):
                if _truthy(C._lookup(ev, n)):
                    self.kev_event = True
                    break

        # ---- behavioural anomaly
        a = _num(_first(ev, "anomaly_score", "behavior.anomaly_score", "ml.anomaly_score"))
        if a is not None:
            v = _clamp(a * 100.0 if a <= 1 else a)
            if self.anom_best is None or v > self.anom_best:
                self.anom_best = v
            if ev.id not in self.anom_ids and len(self.anom_ids) < 5:
                self.anom_ids.append(ev.id)

        # ---- exposure / identity
        if not self.internet_event and _truthy(_first(ev, "internet_facing", "public_facing")):
            self.internet_event = True
        if not self.priv_field and _truthy(_first(ev, "privileged_user", "user.privileged", "privileged")):
            self.priv_field = True
        if _truthy(_first(ev, "impossible_travel")):
            self._id_bump(85.0, "impossible_travel", ev.id)
        if _truthy(_first(ev, "mfa_enabled", "mfa")) is False:
            self._id_bump(65.0, "mfa_not_enforced", ev.id)
        fails = _num(_first(ev, "failed_auth_count", "failed_logins"))
        if fails is not None and fails >= 5:
            self._id_bump(70.0, "repeated_auth_failures", ev.id)
        if et in _AUTH_EVENTS:
            self._id_bump(70.0, f"event:{et}", ev.id)

        for agg in self.spray:  # failed-authentication aggregates (bounded: see tp_risk_engine.spray)
            if agg is not None:
                agg.add(ev)

        # ---- forced rules and dampening: monotone flags, only the ones not decided yet are evaluated
        for i, f in enumerate(forced):
            if f["bad"]:
                continue
            rule = f["rule"]
            if f["event_level"] and not self.ev_flags[i] and _event_matches(rule, ev):
                self.ev_flags[i] = True
            for j, sub in enumerate(f["all_of"]):
                if not self.allof_flags[i][j] and _event_matches(sub, ev):
                    self.allof_flags[i][j] = True
        for i, d in enumerate(damp):
            if not d["bad"] and self.damp_all[i] and not _event_matches(d["rule"]["when"]["all_events"], ev):
                self.damp_all[i] = False

    # ------------------------------------------------------------------ small updaters
    def _entity(self, ent: Entity) -> None:
        if ent.criticality is not None and (self.max_crit is None or ent.criticality > self.max_crit):
            self.max_crit = float(ent.criticality)
        if ent.kind == "host":
            self.host_values.add(ent.value)
        elif ent.kind == "user":
            self.has_user = True
        for lbl in ent.labels:
            low = lbl.lower()
            if low in _INTERNET_LABELS or low == "crown_jewel":
                self.labels.add(low)
            if ent.kind == "user" and low in _PRIV_LABELS:
                self.priv_label_user = True

    def _sev(self, v: float, code: str, ev_id: str) -> None:
        if self.sev_best is None or v > self.sev_best[0]:
            self.sev_best = (v, code, ev_id)

    def _exp_reason(self, reason: str, ev_id: str) -> None:
        if reason not in self.exp_reasons:
            self.exp_reasons.append(reason)
        if ev_id not in self.exp_ids and len(self.exp_ids) < 5:
            self.exp_ids.append(ev_id)

    def _id_bump(self, base: float, code: str, ev_id: str) -> None:
        self.id_max = max(self.id_max, base)
        if code not in self.id_reasons:
            self.id_reasons.append(code)
        if ev_id not in self.id_ids and len(self.id_ids) < 5:
            self.id_ids.append(ev_id)

    # ------------------------------------------------------------------ scoring
    def _asset_aggregates(self, asset_context: list[Entity]) -> tuple[float | None, set[str], set[str], bool, bool]:
        crit, hosts, labels, user, priv = self.max_crit, self.host_values, self.labels, self.has_user, self.priv_label_user
        if asset_context:
            hosts, labels = set(hosts), set(labels)
            for ent in asset_context:
                if ent.criticality is not None and (crit is None or ent.criticality > crit):
                    crit = float(ent.criticality)
                if ent.kind == "host":
                    hosts.add(ent.value)
                elif ent.kind == "user":
                    user = True
                for lbl in ent.labels:
                    low = lbl.lower()
                    if low in _INTERNET_LABELS or low == "crown_jewel":
                        labels.add(low)
                    if ent.kind == "user" and low in _PRIV_LABELS:
                        priv = True
        return crit, hosts, labels, user, priv

    def _known_exploited(self, intel: list[IntelObservation]) -> bool:
        import re

        return self.kev_event or any(o.type == "cve" and o.summary and re.search(r"known.exploited|\bkev\b", o.summary, re.I) for o in intel)

    def derive(self, asset_context: list[Entity], intel: list[IntelObservation]) -> tuple[dict[str, Derived], dict[str, Any]]:
        """The seven components plus the alert-level facts the rules need, from the aggregates."""
        crit, hosts, labels, has_user, priv_label = self._asset_aggregates(asset_context)
        ke = self._known_exploited(intel)
        priv = priv_label or self.priv_field
        first5 = self.first_ids[:5]
        out: dict[str, Derived] = {}

        # source severity
        if self.sev_best is None:
            out["source_severity"] = Derived(None)
        else:
            v, code, eid = self.sev_best
            out["source_severity"] = Derived(round(v, 2), [f"source_severity:{code}"], [eid])

        # asset criticality
        reasons: list[str] = []
        value = crit
        if value is not None:
            reasons.append(f"asset_criticality:{int(value)}")
        if "crown_jewel" in labels:
            value = max(value or 0.0, 90.0)
            reasons.append("asset_label:crown_jewel")
        if labels & _INTERNET_LABELS and value is not None:
            value = _clamp(value + 5.0)
            reasons.append("asset_label:internet_facing")
        out["asset_criticality"] = Derived(None) if value is None else Derived(round(value, 2), reasons, list(first5))

        # exploitability
        evalue, ereasons, eids = self.exp_value, list(self.exp_reasons), list(self.exp_ids)
        if ke:
            evalue = max(evalue or 0.0, 95.0)
            ereasons.append("known_exploited")
            eids = _dedupe([*eids, *self.first_ids])
        out["exploitability"] = Derived(None) if evalue is None else Derived(round(evalue, 2), _dedupe(ereasons), eids[:5])

        # threat intel confidence
        ref = self.ref_time
        valid: list[tuple[float, IntelObservation]] = []
        ireasons: list[str] = []
        for o in intel:
            if o.type == "technique":
                continue
            if o.expiry is not None and ref is not None and C._aware(o.expiry) < C._aware(ref):
                ireasons.append(f"intel_expired:{o.indicator}")
                continue
            valid.append((o.confidence * 100.0 * C._freshness(o, ref), o))
        if not valid:
            out["threat_intel_confidence"] = Derived(None, [r for r in ireasons if r])
        else:
            top = max(v for v, _ in valid)
            if len({o.source for _, o in valid}) >= 2:
                top = _clamp(top + 10.0)
                ireasons.append("intel_corroborated")
            ireasons.append(f"intel_matches:{len(valid)}")
            out["threat_intel_confidence"] = Derived(round(top, 2), ireasons)

        # behavioural anomaly
        if self.anom_best is not None:
            out["behavioral_anomaly"] = Derived(round(self.anom_best, 2), ["anomaly_score_reported"], list(self.anom_ids))
        elif self.techniques:
            out["behavioral_anomaly"] = Derived(min(90.0, 35.0 + 15.0 * len(self.techniques)), [f"attack_techniques_mapped:{len(self.techniques)}"], list(self.tech_event_ids))
        else:
            out["behavioral_anomaly"] = Derived(None)

        # exposure scope
        xreasons: list[str] = []
        xvalue: float | None = None
        if hosts:
            n = len(hosts)
            xvalue = 20.0 if n == 1 else 40.0 if n == 2 else 60.0 if n <= 5 else 80.0
            xreasons.append(f"affected_hosts:{n}")
        if labels & _INTERNET_LABELS or self.internet_event:
            xvalue = _clamp((xvalue or 0.0) + 20.0)
            xreasons.append("internet_facing")
        if any(t.startswith(C._LATERAL_TECHNIQUES) for t in self.techniques):
            xvalue = _clamp((xvalue or 0.0) + 25.0)
            xreasons.append("lateral_movement")
        out["exposure_scope"] = Derived(None) if xvalue is None else Derived(round(xvalue, 2), xreasons, list(first5))

        # identity risk
        ivalue: float | None = None
        irs: list[str] = []
        if has_user:
            ivalue = 20.0
            irs.append("identity_present")
        if priv:
            ivalue = _clamp(max(ivalue or 0.0, 75.0))
            irs.append("privileged_identity")
        if self.id_reasons:
            ivalue = _clamp(max(ivalue or 0.0, self.id_max))
            irs.extend(self.id_reasons)
        if ivalue is not None and priv and ivalue < 75.0:
            ivalue = 75.0
        out["identity_risk"] = Derived(None) if ivalue is None else Derived(round(ivalue, 2), _dedupe(irs), list(self.id_ids))

        facts = {"known_exploited": ke, "max_crit": crit, "privileged": priv}
        if any(a is not None for a in self.spray):
            facts["ip_labels"] = {e.value: {x.lower() for x in e.labels} for e in asset_context if e.kind == "ip"}
        return out, facts

    def forced_rule_matches(self, i: int, rule: dict[str, Any], facts: dict[str, Any], intel: list[IntelObservation]) -> bool:
        """`rules.rule_matches(rule, inputs)` for the i-th forced rule, from the flags."""
        forced = self._plan[0] if self._plan else []
        f = forced[i]
        if f["bad"]:
            return False
        if f["event_level"] and not self.ev_flags[i]:
            return False
        if f["all_of"] and not all(self.allof_flags[i]):
            return False
        if f["spray"] is not None and not self.spray[i].matches(facts.get("ip_labels")):
            return False
        if rule.get("known_exploited") and not facts["known_exploited"]:
            return False
        if "asset_criticality_gte" in rule and (facts["max_crit"] is None or facts["max_crit"] < rule["asset_criticality_gte"]):
            return False
        if "intel_confidence_gte" in rule and not any(o.confidence >= rule["intel_confidence_gte"] for o in intel):
            return False
        return not (rule.get("privileged_identity") and not facts["privileged"])

    def dampening_matches(self, i: int, rule: dict[str, Any], facts: dict[str, Any], intel: list[IntelObservation]) -> bool:
        damp = self._plan[1] if self._plan else []
        if damp[i]["bad"] or self.n_events == 0 or not self.damp_all[i]:
            return False
        unless = rule.get("unless", {})
        if unless.get("known_exploited") and facts["known_exploited"]:
            return False
        if "intel_confidence_gte" in unless and any(o.confidence >= unless["intel_confidence_gte"] for o in intel):
            return False
        return not (unless.get("privileged_identity") and facts["privileged"])

    def score(
        self,
        policy: ScorePolicy | None = None,
        *,
        asset_context: list[Entity] | None = None,
        intel_matches: list[IntelObservation] | None = None,
        computed_at: datetime | None = None,
    ) -> ScoreResult:
        policy = policy or DEFAULT_POLICY
        if policy_fingerprint(policy) != self.policy_fp:
            raise PolicyMismatch("alert score state was built for different rules; rebuild it with AlertScoreState.from_events")
        if self._plan is None:
            self._plan = _rule_plan(policy)
        derived, facts = self.derive(list(asset_context or []), list(intel_matches or []))
        intel = list(intel_matches or [])
        comps: list[ScoreComponent] = []
        missing: list[str] = []
        reasons: list[str] = []
        num = den = total_w = 0.0
        for name in C.COMPONENTS:
            w = float(policy.weights.get(name, 0.0))
            if w <= 0:
                continue
            total_w += w
            d = derived[name]
            comps.append(ScoreComponent(name=name, weight=w, value=d.value, reason_codes=list(d.reason_codes), evidence_ids=list(d.evidence_ids)))  # type: ignore[arg-type]
            if d.value is None:
                missing.append(name)
                reasons.append(f"missing:{name}")
            else:
                num += w * d.value
                den += w

        if resolves_techniques(policy):  # risk-policy-1.5+: an id the ATT&CK release cannot place is named, never silently scored
            for t in self.techniques:
                st = technique_status(t)
                if st in UNRESOLVED:
                    missing.append(f"attack_technique:{t}:{st}")
                    reasons.append(f"unresolved_technique:{t}:{st}")

        if den > 0:
            raw = num / den
        else:
            raw = 0.0
            reasons.append("no_observed_inputs")
        raw = round(max(0.0, min(100.0, raw)), 2)
        completeness = round(den / total_w, 4) if total_w > 0 else 0.0
        if completeness < LOW_COMPLETENESS:
            reasons.append("low_data_completeness")

        base_priority = _label(raw, policy)
        guard_routes_review = False
        if (
            policy.high_requires_completeness is not None
            and completeness < policy.high_requires_completeness
            and priority_rank(base_priority) > priority_rank(Priority.MEDIUM)
        ):
            reasons.append(f"guard:completeness_cap:{base_priority.value}")
            base_priority = Priority.MEDIUM
            guard_routes_review = True
        priority = base_priority
        forced, _ = self._plan
        for idx, rule in enumerate(policy.min_priority_rules):
            rid = rule.get("id", f"rule_{idx}")
            if forced[idx]["bad"]:
                reasons.append(f"invalid_rule:{rid}")
                continue
            if self.forced_rule_matches(idx, rule, facts, intel):
                target = Priority(rule["min"])
                if priority_rank(target) > priority_rank(priority):
                    priority = target
                    reasons.append(f"override:min_priority:{target.value}:{rid}")

        dampened = False
        for idx, rule in enumerate(policy.dampening_rules):
            rid = rule.get("id", f"dampening_{idx}")
            if self._plan[1][idx]["bad"]:
                reasons.append(f"invalid_dampening:{rid}")
                continue
            cap = Priority(rule["max_priority"])
            if priority != Priority.CRITICAL and priority_rank(priority) > priority_rank(cap) and self.dampening_matches(idx, rule, facts, intel):
                reasons.append(f"dampened:{rid}:{priority.value}->{cap.value}")
                priority = cap
                dampened = True
        if guard_routes_review or dampened:
            reasons.append("route:human_review")

        medium_floor = policy.thresholds.get(Priority.MEDIUM, 0.0)
        if completeness < LOW_COMPLETENESS and (priority_rank(priority) < priority_rank(Priority.MEDIUM) and (raw < medium_floor or den == 0)):
            reasons.append("review:low_score_low_completeness")
            reasons.append("route:human_review")

        reasons.insert(0, f"priority:{priority.value}")
        return ScoreResult(
            score=raw, priority=priority, completeness=completeness, components=comps, missing_inputs=missing, reason_codes=reasons,
            policy_version=policy.version, computed_at=computed_at or datetime.now(UTC),
        )

    # ------------------------------------------------------------------ persistence
    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable form, to store beside the alert row."""
        return {
            "v": 1, "policy_fp": self.policy_fp, "n_events": self.n_events, "first_ids": self.first_ids, "ref_time": self.ref_time.isoformat() if self.ref_time else None,
            "max_crit": self.max_crit, "host_values": sorted(self.host_values), "labels": sorted(self.labels), "has_user": self.has_user, "priv_label_user": self.priv_label_user,
            "sev_best": list(self.sev_best) if self.sev_best else None, "exp_value": self.exp_value, "exp_reasons": self.exp_reasons, "exp_ids": self.exp_ids,
            "kev_event": self.kev_event, "anom_best": self.anom_best, "anom_ids": self.anom_ids, "techniques": self.techniques, "tech_event_ids": self.tech_event_ids,
            "internet_event": self.internet_event, "priv_field": self.priv_field, "id_max": self.id_max, "id_reasons": self.id_reasons, "id_ids": self.id_ids,
            "ev_flags": self.ev_flags, "allof_flags": self.allof_flags, "damp_all": self.damp_all,
            **({"spray": [a.to_dict() if a is not None else None for a in self.spray]} if any(a is not None for a in self.spray) else {}),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> AlertScoreState:
        if d.get("v") != 1:
            raise ValueError("unsupported alert score state version")
        st = cls(policy_fp=d["policy_fp"], n_events=d["n_events"], first_ids=list(d["first_ids"]), ref_time=datetime.fromisoformat(d["ref_time"]) if d["ref_time"] else None,
                 max_crit=d["max_crit"], host_values=set(d["host_values"]), labels=set(d["labels"]), has_user=d["has_user"], priv_label_user=d["priv_label_user"],
                 sev_best=tuple(d["sev_best"]) if d["sev_best"] else None, exp_value=d["exp_value"], exp_reasons=list(d["exp_reasons"]), exp_ids=list(d["exp_ids"]),
                 kev_event=d["kev_event"], anom_best=d["anom_best"], anom_ids=list(d["anom_ids"]), techniques=list(d["techniques"]), tech_event_ids=list(d["tech_event_ids"]),
                 internet_event=d["internet_event"], priv_field=d["priv_field"], id_max=d["id_max"], id_reasons=list(d["id_reasons"]), id_ids=list(d["id_ids"]),
                 ev_flags=list(d["ev_flags"]), allof_flags=[list(x) for x in d["allof_flags"]], damp_all=list(d["damp_all"]),
                 spray=[SprayAgg.from_dict(x) if x is not None else None for x in d.get("spray", [])])
        return st


def _label(raw: float, policy: ScorePolicy) -> Priority:
    from .policy import PRIORITY_ORDER

    for p in reversed(PRIORITY_ORDER):
        t = policy.thresholds.get(p)
        if t is not None and raw >= t:
            return p
    return Priority.INFO
