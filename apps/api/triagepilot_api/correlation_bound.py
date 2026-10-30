"""Bounds on correlation (gate r5: cost per event grew ~6x from 1k to 10k events because correlation percolated into one giant component per tenant).

Two bounds, both applied where links are CREATED (existing links stay; nothing here unlinks anything):

* Fan-out cap. An entity (user, IP, host) held by more than ``correlation_fanout_cap`` (K, default 100) alerts inside the rule's OWN window around the alert (host 60 min,
  user 4 h, IP 24 h) is a hub: a NAT / VPN egress address, a shared service account, a jump host or scanner. A hub is not a linking signal for a routine alert (one with
  no ATT&CK technique): it yields no candidates and the rules do not see it as a shared entity. An alert that carries a technique still sees the hub's 50 most recent
  technique-bearing holders and uses the hub as a signal, so a staged chain keeps the link it needs.
  Domains and file hashes are never capped (the rules already treat popular domains as shared infrastructure; a hash is specific by design). K holders is still a signal;
  K + 1 is a hub (the count includes the alert itself).
* Component size cap. A link that would merge components beyond ``correlation_size_cap`` (200) members is refused when the alert being added is routine: no technique and
  priority at most medium. An alert with techniques, or priority high or above, is never refused for size (a late critical alert must not be lost to noise), up to the
  hard ceiling ``correlation_size_hard_cap`` (1000) that keeps the work per chunk bounded.

Component sizes come from the open incidents (an incident IS a component, with its member list), tracked through the batch with a union-find so links made earlier in
the same batch count. Metrics: ``tp_correlation_fanout_capped_total{entity_type}`` and ``tp_correlation_size_capped_total{reason=soft|hard}``; a warning per (tenant, kind)
at most once a minute, naming the entity TYPE, the tenant and a short hash of the value (never the value: users and IPs can be personal data).
"""

from __future__ import annotations

import hashlib
import logging
import time
from bisect import bisect_left, bisect_right
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from tp_correlation import AlertFacts

from .config import get_settings

log = logging.getLogger("triagepilot.correlation")

# the fact attribute, the index kind letter used by the pipeline, and the rule window for each capped entity type
CAPPED = {"host": ("h", "hosts", timedelta(minutes=60)), "user": ("u", "users", timedelta(hours=4)), "ip": ("i", "ips", timedelta(hours=24))}
_KIND_TYPE = {v[0]: k for k, v in CAPPED.items()}
HUB_KINDS = {"h", "u", "i"}


def window_of(kind: str) -> timedelta:
    return CAPPED[_KIND_TYPE[kind]][2]


def type_of(kind: str) -> str:
    return _KIND_TYPE[kind]


ROUTINE_PRIORITIES = {"informational", "low", "medium"}
_last_log: dict[tuple[str, str], float] = {}


def short_hash(value: str) -> str:
    return hashlib.sha1(value.encode(), usedforsecurity=False).hexdigest()[:8]


class FanoutBound:
    """Per-batch hub detection over the in-memory index the pipeline builds. ``index`` maps (kind letter, value) -> alert ids; ``facts`` maps id -> AlertFacts."""

    def __init__(self, tenant_id: str, facts: dict[str, AlertFacts], index: dict[tuple[str, str], list[str]], overrides: dict[tuple[str, str, str], bool] | None = None) -> None:
        s = get_settings()
        self.tenant_id, self.facts, self.cap, self.hub_sources = tenant_id, facts, max(1, s.correlation_fanout_cap), max(1, s.correlation_hub_sources)
        self.index = index
        self.overrides = overrides or {}  # (kind, value, subject id) -> hub?, where the capped holder list could not decide it and an exact count did
        self._sorted: dict[tuple[str, str], list[tuple[datetime, str]]] = {}
        self.reported: set[tuple[str, str]] = set()  # (entity type, value) hubs seen in this batch

    def _times(self, key: tuple[str, str]) -> list[tuple[datetime, str]]:
        arr = self._sorted.get(key)
        if arr is None:
            arr = self._sorted[key] = sorted((self.facts[i].first_seen, i) for i in self.index[key])
        return arr

    def sources(self, subject: AlertFacts, kind: str, value: str) -> list[str] | None:
        """Candidate alert ids for ``subject`` through this entity, or None when the whole index list applies (not a hub, or a kind that is not capped)."""
        etype = _KIND_TYPE.get(kind)
        holders = self.index.get((kind, value), ())
        if etype is None:
            return None
        forced = self.overrides.get((kind, value, subject.id))
        if forced is False or (forced is None and len(holders) <= self.cap):  # fewer than K+1 holders anywhere: cannot be a hub inside any window
            return None
        window = CAPPED[etype][2]
        arr = self._times((kind, value))
        lo = bisect_left(arr, (subject.first_seen - window, ""))
        hi = bisect_right(arr, (subject.last_seen + window, "\U0010ffff"))
        inside = arr[lo:hi]
        if forced is None and len(inside) <= self.cap:
            return None
        self._report(etype, value, max(len(inside), self.cap + 1))
        if not subject.techniques:
            return []  # a routine alert does not link through a hub
        tech = [i for _t, i in reversed(inside) if i != subject.id and self.facts[i].techniques]
        return tech[: self.hub_sources]

    def _report(self, etype: str, value: str, holders: int) -> None:
        key = (etype, value)
        if key in self.reported:
            return
        self.reported.add(key)
        from . import metrics  # (lazy: metrics registers a collector that imports the pipeline)

        metrics.CORR_FANOUT.labels(etype).inc()
        now = time.monotonic()
        if now - _last_log.get((self.tenant_id, etype), -1e9) >= 60.0:
            _last_log[(self.tenant_id, etype)] = now
            log.warning("correlation fan-out cap: a %s is held by %s alerts inside its window in tenant %s (entity %s): it no longer links routine alerts",
                        etype, holders, self.tenant_id, short_hash(value))


class SizeBound:
    """Union-find over components for the links a batch creates. ``members`` maps an alert id to its open incident's id and size (the persisted component)."""

    def __init__(self, incident_of: Callable[[str], tuple[str, int] | None]) -> None:
        s = get_settings()
        self.soft, self.hard = max(2, s.correlation_size_cap), max(s.correlation_size_cap, s.correlation_size_hard_cap)
        self._incident_of = incident_of
        self._parent: dict[str, str] = {}
        self._size: dict[str, int] = {}

    def _node(self, alert_id: str) -> str:
        inc = self._incident_of(alert_id)
        key, size = (f"inc:{inc[0]}", inc[1]) if inc else (alert_id, 1)
        if key not in self._parent:
            self._parent[key], self._size[key] = key, size
        return key

    def _find(self, k: str) -> str:
        while self._parent[k] != k:
            self._parent[k] = self._parent[self._parent[k]]
            k = self._parent[k]
        return k

    def allow(self, alert_id: str, other_id: str, routine: bool) -> bool:
        """May a link between these two alerts be created? ``routine``: the alert being added has no technique and priority <= medium."""
        a, b = self._find(self._node(alert_id)), self._find(self._node(other_id))
        if a == b:
            return True
        merged = self._size[a] + self._size[b]
        from . import metrics

        if merged > self.hard:
            metrics.CORR_SIZE.labels("hard").inc()
            return False
        if merged > self.soft and routine:
            metrics.CORR_SIZE.labels("soft").inc()
            return False
        self._parent[b] = a
        self._size[a] = merged
        return True


def open_component_lookup(db: Any, tenant_id: str) -> Callable[[str], tuple[str, int] | None]:  # noqa: ANN401
    """alert id -> (open incident id, its member count): the persisted components, read once (the same read ``refresh_incidents`` needs next)."""
    from .incidents import open_member_sets

    owner: dict[str, tuple[str, int]] = {}
    for iid, members in open_member_sets(db, tenant_id).items():
        for m in members:
            owner[m] = (iid, len(members))
    return owner.get


def without_hubs(f: AlertFacts, hubs: dict[str, set[str]]) -> AlertFacts:
    """``f`` without its hub entities (kind letter -> values): the correlation rules then see no shared host / user / IP through them, so a hub is not a signal for a routine alert."""
    return replace(f, hosts=f.hosts - hubs.get("h", set()), users=f.users - hubs.get("u", set()), ips=f.ips - hubs.get("i", set()))


def is_routine(facts: AlertFacts, priority: str) -> bool:
    return not facts.techniques and priority in ROUTINE_PRIORITIES


__all__: list[Any] = ["FanoutBound", "SizeBound", "is_routine", "open_component_lookup", "short_hash", "without_hubs"]
