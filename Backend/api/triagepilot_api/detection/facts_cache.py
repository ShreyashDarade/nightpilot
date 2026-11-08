"""A per-process cache of correlation facts (what ``pipeline._facts`` reads from an alert), so a write chunk does not read and parse the entities JSON of every candidate again.

Gate r8 profile: under fp2 alerts are few and entity-rich, so almost every alert of a tenant is a candidate of some alert in a 100-event chunk: ``_facts`` ran about 3 200 times per
chunk, 2.4 ms per event of ``correlate_batch``. An alert's facts change only when ``process_raw`` writes a repeat occurrence onto it (it is the one writer of first_seen, last_seen,
entities and attack_techniques; the same block adds one to ``occurrence_count``), so a candidate is read as a NARROW row, (occurrence_count, first_seen, last_seen, fingerprint), and
its facts are parsed only when that version differs from the cached one.

The contract, which tests pin (``test_facts_cache.py``): nothing updates the entities, techniques or times of an existing alert without a new occurrence. A path that does must
call ``clear`` (or write through ``process_raw``). The version is read from the database on EVERY use and never trusted from memory, so API replicas and the synchronous path (other
processes writing the same tenant) stay coherent. An alert this transaction has written is never cached from its in-flight state (a rollback could leave a version that matches
nothing committed): ``db.info["tp_alerts_written"]`` lists them.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.correlation import AlertFacts
from triagepilot_api.core.config import get_settings
from triagepilot_api.db.models import AlertRow

Version = tuple[Any, ...]
_IN = {"postgresql": 4000}
_IN_DEFAULT = 400  # SQLite's bound-variable limit is 999


def weight_of(f: AlertFacts) -> int:
    """What an entry costs: one plus every member of its entity / technique sets. An entity-rich fp2 alert (up to 64 entities and several techniques) is about 7 KB parsed, so memory
    follows the total set members, not the number of alerts: a few huge alerts cannot use what thousands of ordinary ones would."""
    return 1 + len(f.hosts) + len(f.users) + len(f.ips) + len(f.domains) + len(f.hashes) + len(f.techniques) + len(f.rule_keys)


class FactsCache:
    """(tenant, alert id) -> (version, facts), least recently used first out, bounded by entries (``correlation_facts_cache_size``) AND by the total ``weight_of`` of what it holds
    (``correlation_facts_cache_elements``). Thread-safe (consumer threads of several tenants, API threads)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: OrderedDict[tuple[str, str], tuple[Version, AlertFacts, int]] = OrderedDict()
        self._elements = 0

    def get(self, tenant: str, alert_id: str, version: Version) -> AlertFacts | None:
        with self._lock:
            hit = self._data.get((tenant, alert_id))
            if hit is None or hit[0] != version:
                return None
            self._data.move_to_end((tenant, alert_id))
            return hit[1]

    def put_many(self, tenant: str, items: Iterable[tuple[str, Version, AlertFacts]]) -> None:
        s = get_settings()
        cap, budget = max(0, s.correlation_facts_cache_size), max(0, s.correlation_facts_cache_elements)
        with self._lock:
            for alert_id, version, facts in items:
                old = self._data.pop((tenant, alert_id), None)
                if old is not None:
                    self._elements -= old[2]
                w = weight_of(facts)
                self._data[(tenant, alert_id)] = (version, facts, w)
                self._elements += w
            while self._data and (len(self._data) > cap or self._elements > budget):
                self._elements -= self._data.popitem(last=False)[1][2]
            self._publish()

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._elements = 0
            self._publish()

    def _publish(self) -> None:
        from triagepilot_api.core import (
            metrics,  # (lazy: metrics registers a collector that imports the pipeline)
        )

        metrics.CORR_FACTS_ENTRIES.set(len(self._data))
        metrics.CORR_FACTS_ELEMENTS.set(self._elements)

    def elements(self) -> int:
        return self._elements

    def __len__(self) -> int:
        return len(self._data)


CACHE = FactsCache()


def version_of(occurrence_count: int, first_seen: Any, last_seen: Any, fingerprint: str) -> Version:  # noqa: ANN401
    return (occurrence_count, first_seen, last_seen, fingerprint)


def load(db: Session, tenant_id: str, ids: Iterable[str], to_facts: Callable[[Any], AlertFacts]) -> dict[str, AlertFacts]:
    """Facts of the given alerts. One narrow read for the versions; the entities and techniques of the alerts whose version moved (or were never cached) in a second one."""
    from triagepilot_api.core import metrics

    wanted = sorted(set(ids))
    out: dict[str, AlertFacts] = {}
    if not wanted:
        return out
    step = _IN.get(db.get_bind().dialect.name, _IN_DEFAULT)
    written: set[str] = db.info.get("tp_alerts_written", set())
    stale: list[str] = []
    for i in range(0, len(wanted), step):
        part = wanted[i:i + step]
        for r in db.execute(select(AlertRow.id, AlertRow.occurrence_count, AlertRow.first_seen, AlertRow.last_seen, AlertRow.fingerprint).where(
                AlertRow.tenant_id == tenant_id, AlertRow.id.in_(part))):
            hit = None if r.id in written else CACHE.get(tenant_id, r.id, version_of(r.occurrence_count, r.first_seen, r.last_seen, r.fingerprint))
            if hit is not None:
                out[r.id] = hit
            else:
                stale.append(r.id)
    metrics.CORR_FACTS.labels("hit").inc(len(out))
    if stale:
        metrics.CORR_FACTS.labels("parsed").inc(len(stale))
        fresh: list[tuple[str, Version, AlertFacts]] = []
        for i in range(0, len(stale), step):
            for r in db.execute(select(AlertRow.id, AlertRow.tenant_id, AlertRow.first_seen, AlertRow.last_seen, AlertRow.entities, AlertRow.attack_techniques, AlertRow.fingerprint,
                                       AlertRow.occurrence_count).where(AlertRow.tenant_id == tenant_id, AlertRow.id.in_(stale[i:i + step]))):
                f = to_facts(r)
                out[r.id] = f
                if r.id not in written:
                    fresh.append((r.id, version_of(r.occurrence_count, r.first_seen, r.last_seen, r.fingerprint), f))  # the version of THIS read, not of the first one
        CACHE.put_many(tenant_id, fresh)
    return out


def clear() -> None:
    CACHE.clear()
