"""Incident-level (attack-chain) scoring, deterministic and versioned (docs/design/AGENTIC_THREATS.md).

Why: the signal for a multi-stage intrusion can exist as several individually unremarkable alerts. This scorer lets
linked alerts add up as the chain progresses through kill-chain stages, records every stage's contribution so the UI
can show how lows accumulated, and never lets an incident rank below its own highest member alert.

    score = anchor_weight * strongest_member_score + sum(stage bonuses) + progression bonus + link bonus   (cap 100)

Stage bonuses are scaled by the representing alert's own score (floor + (1-floor)*score/100) so low alerts still
count. Priority = max(score thresholds, chain-shape rules, strongest member priority). Only alerts connected to the
anchor alert through the supplied edges count; unlinked alerts never inflate a chain, and Critical shapes need at
least one observed/analyst-confirmed link (heuristic-only links cannot page).
"""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict, defaultdict
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, NamedTuple

from triagepilot_schemas import (
    ChainEntry,
    Entity,
    IncidentInputs,
    IncidentScore,
    NormalizedEvent,
    Priority,
    ScorePolicy,
)

from .chain_policy import CHAIN_RULE_KEYS, DEFAULT_CHAIN_POLICY, ChainPolicy
from .components import _lookup
from .engine import LOW_COMPLETENESS
from .policy import DEFAULT_POLICY, priority_rank
from .rules import _present, event_matches

_ENTITY_PREF = ("host", "user", "ip", "domain", "cloud_resource")


def score_incident(
    inputs: IncidentInputs,
    chain_policy: ChainPolicy | None = None,
    score_policy: ScorePolicy | None = None,
    *,
    computed_at: datetime | None = None,
    cache: StageCache | None = None,
    event_ids: Mapping[str, Sequence[str]] | None = None,
    load_events: Callable[[str], list[NormalizedEvent]] | None = None,
) -> IncidentScore:
    """Score an incident. `cache` (optional) remembers each member alert's stage candidates, so re-scoring an incident after ONE new or changed alert only matches stage rules
    against that alert's events instead of every event of every member; the result is identical with or without it (see `StageCache` for the contract).

    Skipping the event load for cached alerts: pass `event_ids={alert_id: [event ids in event_time order]}` (what a cheap `SELECT id, event_time` returns, with the SAME limit and
    order the full load would use) and leave `IncidentAlertInput.events` EMPTY for members you did not load. A member found in the cache is served from it without touching its events;
    for a member NOT in the cache the events come from `IncidentAlertInput.events` if present, else from `load_events(alert_id)`; if neither exists a ValueError names the alert
    (a silent empty scan would under-score the incident). Alerts without an `event_ids` entry fall back to the ids of their `events`. `cache.is_cached(...)` tells beforehand."""
    cp = chain_policy or DEFAULT_CHAIN_POLICY
    sp = score_policy or DEFAULT_POLICY
    now = computed_at or datetime.now(UTC)
    alerts = {a.alert_id: a for a in inputs.alerts}
    if not alerts:
        return IncidentScore(
            incident_id=inputs.incident_id, score=0.0, priority=Priority.INFO, completeness=0.0, stage_reached=None,
            stages_seen=[], chain=[], breakdown={"anchor": 0.0, "stage_total": 0.0, "progression": 0.0, "links": 0.0},
            forced_by_rule=None, page_required=False, page_reason=None, review_required=True,
            reason_codes=["priority:informational", "no_alerts", "review:low_score_low_completeness", "route:human_review"],
            policy_version=cp.version, score_policy_version=sp.version, computed_at=now,
        )

    # ---- which alerts count: the connected component of the strongest alert
    anchor = min(alerts.values(), key=lambda a: (-a.score.score, a.first_seen, a.alert_id))
    adj: dict[str, set[str]] = defaultdict(set)
    for e in inputs.edges:
        if e.from_alert_id in alerts and e.to_alert_id in alerts:
            adj[e.from_alert_id].add(e.to_alert_id)
            adj[e.to_alert_id].add(e.from_alert_id)
    comp = {anchor.alert_id}
    stack = [anchor.alert_id]
    while stack:
        for nxt in adj[stack.pop()]:
            if nxt not in comp:
                comp.add(nxt)
                stack.append(nxt)
    reasons: list[str] = []
    for aid in sorted(set(alerts) - comp):
        reasons.append(f"chain:unlinked_alert:{aid}")
    members = [alerts[a] for a in sorted(comp)]
    edges = [e for e in inputs.edges if e.from_alert_id in comp and e.to_alert_id in comp]

    # ---- stage candidates
    cands: dict[str, list[tuple[Any, str | None, datetime, Entity | None]]] = defaultdict(list)  # stage -> (alert, technique, time, entity)
    exempt_events = 0
    for al in members:
        items, exempt = _alert_candidates(al, cp, cache, event_ids=event_ids, load_events=load_events)
        exempt_events += exempt
        for stage, tech, at, entity in items:
            cands[stage].append((al, tech, at, entity))

    if exempt_events:
        reasons.append(f"chain:authorized_events_excluded:{exempt_events}")
    entries: list[ChainEntry] = []
    stage_total = 0.0
    for stage, lst in cands.items():
        rep = min(lst, key=lambda c: (-c[0].score.score, c[2], c[0].alert_id))
        bonus = cp.stages[stage][1] * (cp.contribution_floor + (1 - cp.contribution_floor) * rep[0].score.score / 100.0)
        bonus = round(bonus, 2)
        stage_total += bonus
        for c in lst:
            # model_construct: every field is already a validated value (stage names come from the policy, the entity is a model instance), so skip re-validating thousands of entries
            entries.append(ChainEntry.model_construct(
                stage=stage, alert_id=c[0].alert_id, technique=c[1], entity=c[3], at=c[2], score_contribution=bonus if c is rep else 0.0,
            ))
    entries.sort(key=lambda e: (e.at, cp.stages[e.stage][0], e.alert_id))
    stage_order = list(cp.stages)
    stages_seen = sorted(cands, key=lambda s: (cp.stages[s][0], stage_order.index(s)))
    ranks = {cp.stages[s][0] for s in stages_seen}
    progression = min(cp.progression_cap, cp.progression_per_stage * max(len(ranks) - 1, 0))

    # A link only evidences a chain if BOTH ends contributed a stage. An edge to a benign / exempt / stage-less alert
    # (e.g. a CI fetch joined by weak correlation) is noise: it must not add points or satisfy the confirmed-link rule.
    contributing = {c[0].alert_id for lst in cands.values() for c in lst}
    chain_edges = [e for e in edges if e.from_alert_id in contributing and e.to_alert_id in contributing]
    links = 0.0
    kinds: dict[str, int] = defaultdict(int)
    for e in chain_edges:
        kinds[e.kind] += 1
    for kind, n in kinds.items():
        per, cap = cp.link_points.get(kind, (0.0, 0.0))
        links += min(cap, per * n)
    confirmed_links = kinds["observed"] + kinds["analyst_confirmed"]

    anchor_pts = cp.anchor_weight * anchor.score.score
    raw = anchor_pts + stage_total + progression + links
    final_score = round(min(100.0, raw), 2)
    if raw > 100.0:
        reasons.append("score_capped_at_100")
    breakdown = {
        "anchor": round(anchor_pts, 2), "stage_total": round(stage_total, 2),
        "progression": round(progression, 2), "links": round(links, 2),
    }

    # ---- priority
    final = _label(final_score, sp)
    forced: str | None = None
    for rule in cp.chain_rules:
        rid = rule.get("id", "chain_rule")
        if set(rule) - CHAIN_RULE_KEYS:
            reasons.append(f"invalid_chain_rule:{rid}")
            continue
        if not _shape_matches(rule, set(stages_seen)):
            continue
        if rule.get("confirmed_links") and len(contributing) > 1 and confirmed_links == 0:
            reasons.append(f"chain:rule_withheld_inferred_links_only:{rid}")
            continue
        target = Priority(rule["min"])
        if priority_rank(target) > priority_rank(final):
            final, forced = target, rid
            reasons.append(f"override:min_priority:{target.value}:{rid}")

    member_top = max(members, key=lambda a: (priority_rank(a.score.priority), a.score.score))
    if priority_rank(member_top.score.priority) > priority_rank(final):
        final = member_top.score.priority
        forced = _override_rule(member_top.score.reason_codes, final.value) or f"alert_priority:{member_top.alert_id}"
        reasons.append(f"forced:member_alert:{member_top.alert_id}")

    completeness = round(sum(a.score.completeness for a in members) / len(members), 4)
    if len(contributing) > 1 and not confirmed_links:
        reasons.append("chain:inferred_links_only")
    if len(members) > 1 and not edges:
        reasons.append("chain:alerts_not_linked")
    if _time_ordered(entries, cp):
        reasons.append("chain:time_ordered")
    top_member_rank = max(priority_rank(a.score.priority) for a in members)
    if len(members) > 1 and top_member_rank <= priority_rank(Priority.MEDIUM) and priority_rank(final) >= priority_rank(Priority.HIGH):
        reasons.append("chain:lows_escalated")
    reasons.insert(0, f"priority:{final.value}")
    reasons.insert(1, f"stages:{len(stages_seen)}")

    medium_floor = sp.thresholds.get(Priority.MEDIUM, 0.0)
    review = completeness < LOW_COMPLETENESS and priority_rank(final) < priority_rank(Priority.MEDIUM) and final_score < medium_floor
    if review:
        reasons += ["review:low_score_low_completeness", "route:human_review"]

    page = final == Priority.CRITICAL
    page_reason = None
    if page:
        page_reason = f"forced by rule {forced}" if forced else f"incident score {final_score} >= critical threshold {sp.thresholds[Priority.CRITICAL]}"
    return IncidentScore(
        incident_id=inputs.incident_id, score=final_score, priority=final, completeness=completeness,
        stage_reached=stages_seen[-1] if stages_seen else None,  # type: ignore[arg-type]
        stages_seen=stages_seen,  # type: ignore[arg-type]
        chain=entries, breakdown=breakdown, forced_by_rule=forced, page_required=page, page_reason=page_reason,
        review_required=review, reason_codes=reasons, policy_version=cp.version, score_policy_version=sp.version, computed_at=now,
    )


def is_incident_reproducible(
    inputs: IncidentInputs, recorded: IncidentScore, chain_policy: ChainPolicy | None = None, score_policy: ScorePolicy | None = None
) -> bool:
    fresh = score_incident(inputs, chain_policy, score_policy, computed_at=recorded.computed_at)
    return fresh.model_dump(mode="json") == recorded.model_dump(mode="json")


# ------------------------------------------------------------------ helpers


Candidates = list[tuple[str, str | None, datetime, Entity | None]]  # (stage, technique, time of the first event that shows it, that event's entity)


def candidates_digest(items: Candidates, exempt: int) -> str:
    """A stable hash of EXACTLY what `score_incident` reads from one alert's events: its stage candidates and its count of exempt events. Two event lists with the same digest score
    the same, whatever their ids: so a repeat occurrence that shows no new stage leaves it, and the incident signature built on it, unchanged."""
    body = [[stage, tech, t.isoformat(), ent.model_dump(mode="json") if ent is not None else None] for stage, tech, t, ent in items]
    return hashlib.sha1(json.dumps([body, exempt], sort_keys=True, default=str).encode(), usedforsecurity=False).hexdigest()[:20]


class Absorbed(NamedTuple):
    """The result of `StageCache.absorb`: the alert's event ids after the new events (the new cache key), its candidates, exempt count and `candidates_digest`."""

    event_ids: tuple[str, ...]
    items: Candidates
    exempt: int
    digest: str


def _scan(ordered: Sequence[NormalizedEvent], cp: ChainPolicy, seen: set[tuple[str, str | None]], items: Candidates) -> int:
    """Append the candidates of `ordered` (in scan order) to `items`, extending `seen`; returns how many of the events were exempt."""
    exempt = 0
    for ev in ordered:
        if any(_present(_lookup(ev, f)) for f in cp.exempt_fields):
            exempt += 1  # sanctioned activity (e.g. a matched change ticket) does not build a chain
            continue
        for stage, tech in _event_stages(ev, cp):
            if (stage, tech) in seen or stage not in cp.stages:
                continue
            seen.add((stage, tech))
            items.append((stage, tech, ev.event_time, _pick_entity(ev)))
    return exempt


class EventHit(NamedTuple):
    """What ONE event contributes to its alert's stage candidates, computed when the event is accepted (`event_hit`) so the event itself need not be kept: its id and time (the order and
    the cache key), whether it is exempt, the (stage, technique) pairs it shows (only stages of the policy) and the entity that would represent it. An event that shows no stage and is
    not exempt is just (id, time): a few bytes. `policy` ties the hit to the chain policy it was computed under (`absorb_hits` refuses another)."""

    event_id: str
    event_time: datetime
    exempt: bool
    stages: tuple[tuple[str, str | None], ...]
    entity: Entity | None
    policy: tuple[Any, ...]


def _policy_key(cp: ChainPolicy) -> tuple[Any, ...]:
    return (cp.version, tuple(cp.exempt_fields))


def event_hit(ev: NormalizedEvent, chain_policy: ChainPolicy | None = None) -> EventHit:
    """The hit of one event under `chain_policy` (default: the default policy). Pure and cheap: the same per-event work the full scan does, done once at accept time."""
    cp = chain_policy or DEFAULT_CHAIN_POLICY
    if any(_present(_lookup(ev, f)) for f in cp.exempt_fields):
        return EventHit(ev.id, ev.event_time, True, (), None, _policy_key(cp))
    stages = tuple((stage, tech) for stage, tech in _event_stages(ev, cp) if stage in cp.stages)
    return EventHit(ev.id, ev.event_time, False, stages, _pick_entity(ev) if stages else None, _policy_key(cp))


def _scan_hits(ordered: Sequence[EventHit], seen: set[tuple[str, str | None]], items: Candidates) -> int:
    """`_scan` over hits: append the candidates of `ordered` (in scan order) to `items`, extending `seen`; returns how many of the events were exempt."""
    exempt = 0
    for h in ordered:
        if h.exempt:
            exempt += 1
            continue
        for stage, tech in h.stages:
            if (stage, tech) in seen:
                continue
            seen.add((stage, tech))
            items.append((stage, tech, h.event_time, h.entity))
    return exempt


class StageCache:
    """Per-alert stage candidates for `score_incident`, bounded (LRU). Key: (alert id, the ids of its events in time order, chain policy version, exempt fields).

    CONTRACT: events are immutable while cached. If an event's fields are rewritten under the same id (for example `mark_out_of_scope` adding `agent_out_of_scope`),
    call `invalidate(alert_id)` (or `clear()`); a NEW event on an alert changes the key by itself. Safe to share between threads for reads of existing keys; give each
    worker its own instance otherwise (a lost update only costs a recompute)."""

    def __init__(self, max_alerts: int = 20000) -> None:
        self.max_alerts = max_alerts
        self._d: OrderedDict[tuple[Any, ...], tuple[list[tuple[str, str | None, datetime, Entity | None]], int]] = OrderedDict()
        self._tail: dict[tuple[Any, ...], tuple[datetime, str]] = {}  # key -> (event_time, id) of the LAST event the entry covers: what `absorb` checks new events against
        self.hits = 0
        self.misses = 0

    def get(self, key: tuple[Any, ...]) -> tuple[list[tuple[str, str | None, datetime, Entity | None]], int] | None:
        v = self._d.get(key)
        if v is None:
            self.misses += 1
            return None
        self._d.move_to_end(key)
        self.hits += 1
        return v

    def put(self, key: tuple[Any, ...], value: tuple[list[tuple[str, str | None, datetime, Entity | None]], int], tail: tuple[datetime, str] | None = None) -> None:
        self._d[key] = value
        self._d.move_to_end(key)
        if tail is not None:
            self._tail[key] = tail
        else:
            self._tail.pop(key, None)  # (an entry without a tail can be served, but never absorbed into: its order cannot be checked)
        while len(self._d) > self.max_alerts:
            old, _ = self._d.popitem(last=False)
            self._tail.pop(old, None)

    @staticmethod
    def key(alert_id: str, event_ids: Sequence[str], cp: ChainPolicy | None = None) -> tuple[Any, ...]:
        cp = cp or DEFAULT_CHAIN_POLICY
        return (alert_id, tuple(event_ids), cp.version, tuple(cp.exempt_fields))

    def is_cached(self, alert_id: str, event_ids: Sequence[str], chain_policy: ChainPolicy | None = None) -> bool:
        """True if `score_incident(..., cache=self, event_ids={alert_id: event_ids})` can serve this alert without its events (does not touch hit/miss counters or LRU order)."""
        return self.key(alert_id, event_ids, chain_policy) in self._d

    def invalidate(self, alert_id: str) -> None:
        for k in [k for k in self._d if k[0] == alert_id]:
            del self._d[k]
            self._tail.pop(k, None)

    def clear(self) -> None:
        self._d.clear()
        self._tail.clear()

    def digest_for(self, alert_id: str, event_ids: Sequence[str], chain_policy: ChainPolicy | None = None) -> str | None:
        """`candidates_digest` of a cached entry, or None when it is not cached (does not touch hit/miss counters or LRU order)."""
        v = self._d.get(self.key(alert_id, event_ids, chain_policy))
        return None if v is None else candidates_digest(v[0], v[1])

    def absorb(self, alert_id: str, old_event_ids: Sequence[str], new_events: Sequence[NormalizedEvent], chain_policy: ChainPolicy | None = None, *,
               limit: int | None = None) -> Absorbed | None:
        """`absorb_hits` for events (their hits are computed here, under `chain_policy`)."""
        cp = chain_policy or DEFAULT_CHAIN_POLICY
        return self.absorb_hits(alert_id, old_event_ids, [event_hit(e, cp) for e in new_events], cp, limit=limit)

    def absorb_hits(self, alert_id: str, old_event_ids: Sequence[str], hits: Sequence[EventHit], chain_policy: ChainPolicy | None = None, *,
                    limit: int | None = None) -> Absorbed | None:
        """Extend a cached entry with events that arrived after it, from their `EventHit`s (so the events need not be kept): the result is EXACTLY what the full scan of (old + new events) in (event_time, id) order
        gives (the order `_member_event_ids` / `_load_events` use), so a repeat does not have to reload and rescan the alert.

        Returns None, and the caller falls back to the normal path, whenever exactness cannot be shown: the old entry is not cached (or has no recorded tail), a new event sorts
        BEFORE the entry's last event (a late arrival would change which event shows a stage), a new event is already covered, a hit was computed under another chain policy, or the times
        cannot be compared.
        `limit` is the alert's event window (the first N events in order): an entry already at the window absorbs nothing (its candidates cannot change); otherwise only the
        first `limit - len(old)` new events count. The new entry is stored under the new key and the old one is dropped (it is superseded)."""
        cp = chain_policy or DEFAULT_CHAIN_POLICY
        old = tuple(old_event_ids)
        old_key = self.key(alert_id, old, cp)
        entry = self._d.get(old_key)
        if entry is None:
            return None
        tail = self._tail.get(old_key)
        if tail is None and old:
            return None
        if any(h.policy != _policy_key(cp) for h in hits):
            return None
        try:
            new = sorted(hits, key=lambda h: (h.event_time, h.event_id))
            ids = [h.event_id for h in new]
            if len(set(ids)) != len(ids) or not set(ids).isdisjoint(old):
                return None
            if new and tail is not None and (new[0].event_time, new[0].event_id) < tail:
                return None
        except TypeError:  # naive against aware times, or any other incomparable pair
            return None
        take = new if limit is None else new[: max(0, limit - len(old))]
        items, exempt = list(entry[0]), entry[1]
        if take:
            seen = {(stage, tech) for stage, tech, _t, _e in items}
            exempt += _scan_hits(take, seen, items)
            new_ids = old + tuple(h.event_id for h in take)
            new_key = self.key(alert_id, new_ids, cp)
            del self._d[old_key]
            self._tail.pop(old_key, None)
            self.put(new_key, (items, exempt), (take[-1].event_time, take[-1].event_id))
        else:
            new_ids = old
            self._d.move_to_end(old_key)
        return Absorbed(new_ids, items, exempt, candidates_digest(items, exempt))

    def __len__(self) -> int:
        return len(self._d)


def _alert_candidates(
    al: Any, cp: ChainPolicy, cache: StageCache | None, *, event_ids: Mapping[str, Sequence[str]] | None = None,
    load_events: Callable[[str], list[NormalizedEvent]] | None = None,
) -> tuple[list[tuple[str, str | None, datetime, Entity | None]], int]:
    """(stage, technique, time, entity) candidates of ONE alert in the order the full scan produces them, and its count of exempt events."""
    given = event_ids.get(al.alert_id) if event_ids is not None else None
    ordered = None
    key = None
    if cache is not None:
        if given is not None:
            ids = tuple(given)
        else:
            ordered = sorted(al.events, key=lambda e: e.event_time)
            ids = tuple(e.id for e in ordered)
        key = cache.key(al.alert_id, ids, cp)
        hit = cache.get(key)
        if hit is not None:
            return hit
    events = al.events
    if not events and given is not None and load_events is not None:
        events = load_events(al.alert_id)
    if not events and given:  # ids were announced but nothing to scan: refuse instead of scoring an empty alert
        raise ValueError(f"stage candidates for alert {al.alert_id} are not cached and no events were supplied (pass them or a load_events callback)")
    if ordered is None or events is not al.events:
        ordered = sorted(events, key=lambda e: e.event_time)
    items: Candidates = []
    exempt = _scan(ordered, cp, set(), items)
    result = (items, exempt)
    if cache is not None and key is not None:
        cache.put(key, result, max(((e.event_time, e.id) for e in ordered), default=None))
    return result


_PLAN: dict[int, tuple[ChainPolicy, list[tuple[str, dict[str, Any], str | None]]]] = {}


def _stage_plan(cp: ChainPolicy) -> list[tuple[str, dict[str, Any], str | None]]:
    """The stage rules split into (stage, event-level body, technique) once per policy object instead of once per event."""
    hit = _PLAN.get(id(cp))
    if hit is not None and hit[0] is cp:
        return hit[1]
    plan = [(rule["stage"], {k: v for k, v in rule.items() if k != "stage"}, rule.get("technique")) for rule in cp.stage_rules]
    if len(_PLAN) > 64:
        _PLAN.clear()
    _PLAN[id(cp)] = (cp, plan)
    return plan


def _event_stages(ev: NormalizedEvent, cp: ChainPolicy) -> list[tuple[str, str | None]]:
    out: dict[tuple[str, str | None], None] = {}
    for stage, body, want in _stage_plan(cp):
        if not event_matches(body, ev):
            continue
        tech = None
        if want is not None:
            tech = next((t for t in ev.attack_techniques if t == want or t.startswith(want + ".")), None)
        out[(stage, tech)] = None
    # a technique-labelled hit supersedes an unlabelled hit for the same stage
    labelled = {s for (s, t) in out if t is not None}
    return [(s, t) for (s, t) in out if t is not None or s not in labelled]


def _pick_entity(ev: NormalizedEvent) -> Entity | None:
    for kind in _ENTITY_PREF:
        for e in ev.entities:
            if e.kind == kind:
                return e
    return ev.entities[0] if ev.entities else None


def _label(raw: float, policy: ScorePolicy) -> Priority:
    for p in sorted(policy.thresholds, key=priority_rank, reverse=True):
        if raw >= policy.thresholds[p]:
            return p
    return Priority.INFO


def _shape_matches(rule: dict[str, Any], stages: set[str]) -> bool:
    if len(stages) < rule.get("min_stages", 0):
        return False
    if "requires_any" in rule and not stages & set(rule["requires_any"]):
        return False
    if "and_any" in rule and not stages & set(rule["and_any"]):
        return False
    if "stages_all" in rule and not set(rule["stages_all"]) <= stages:
        return False
    return any(k in rule for k in ("min_stages", "requires_any", "and_any", "stages_all"))


def _override_rule(reason_codes: list[str], priority: str) -> str | None:
    prefix = f"override:min_priority:{priority}:"
    for r in reason_codes:
        if r.startswith(prefix):
            return r[len(prefix):]
    return None


def _time_ordered(entries: list[ChainEntry], cp: ChainPolicy) -> bool:
    """True if stage ranks never go backwards over time (a clean progression; informational only)."""
    ranks = [cp.stages[e.stage][0] for e in entries if e.score_contribution > 0]
    return len(ranks) > 1 and all(b >= a for a, b in zip(ranks, ranks[1:], strict=False))
