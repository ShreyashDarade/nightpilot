"""In-memory EvidenceTools for evals and tests. Tenant-bound like the backend's: tenant hints in args are ignored,
and every returned record is registered as Evidence so it can be cited."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from triagepilot.enrichment import OfflineIntelProvider, normalize_indicator
from triagepilot.retrieval import HybridRetriever, bundled_runbooks
from triagepilot_schemas import Entity, Evidence, NormalizedEvent

_EPOCH = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


def make_id(tenant_id: str, kind: str, ref: str) -> str:
    return "ev_" + hashlib.sha1(f"{tenant_id}|{kind}|{ref}".encode()).hexdigest()[:12]


def _hash(obj: Any) -> str:
    return hashlib.sha256(repr(obj).encode()).hexdigest()


def event_to_evidence(tenant_id: str, ev: NormalizedEvent) -> Evidence:
    msg = ev.fields.get("message") or ev.fields.get("full_log") or ""
    return Evidence(
        id=make_id(tenant_id, "event", ev.id), tenant_id=tenant_id, source_type="event", source_ref=ev.id,
        title=ev.title, snippet=(f"{ev.title}. {msg}")[:500],
        fields={
            "title": ev.title, "event_type": ev.event_type, "severity_native": ev.severity_native,
            "entities": [e.model_dump() for e in ev.entities], "attack_techniques": list(ev.attack_techniques),
            "fields": dict(ev.fields),
        },
        observed_at=ev.event_time, hash=_hash(ev.model_dump(mode="json")),
    )


class FakeEvidenceTools:
    """Implements triagepilot_schemas.protocols.EvidenceTools for one tenant."""

    def __init__(
        self,
        tenant_id: str,
        *,
        alert_events: dict[str, list[NormalizedEvent]] | None = None,
        neighbor_events: list[NormalizedEvent] | None = None,
        assets: list[Entity] | None = None,
        retriever: HybridRetriever | None = None,
        intel: OfflineIntelProvider | None = None,
        injected: list[Evidence] | None = None,  # extra records appended to get_alert_events (adversarial tests)
        reference_time: datetime | None = None,
    ) -> None:
        self.tenant_id = tenant_id
        self.alert_events = alert_events or {}
        self.neighbors = neighbor_events or []
        self.assets = {a.value.lower(): a for a in (assets or [])}
        self.retriever = retriever or HybridRetriever(bundled_runbooks(), embedder=None)
        self.intel = intel or OfflineIntelProvider()
        self.injected = injected or []
        self.ref = reference_time or _EPOCH
        self.registry: dict[str, Evidence] = {}
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.retrieval_version = self.retriever.version

    def _reg(self, evs: list[Evidence]) -> list[Evidence]:
        for e in evs:
            self.registry[e.id] = e
        return evs

    def get_alert_events(self, alert_id: str) -> list[Evidence]:
        self.calls.append(("get_alert_events", {"alert_id": alert_id}))
        evs = [event_to_evidence(self.tenant_id, e) for e in self.alert_events.get(alert_id, [])]
        return self._reg(evs + list(self.injected))

    def search_events(self, *, entity: str | None = None, text: str | None = None, window_minutes: int = 60, limit: int = 50) -> list[Evidence]:
        self.calls.append(("search_events", {"entity": entity, "text": text, "window_minutes": window_minutes, "limit": limit}))
        out = []
        for e in self.neighbors:
            hay = " ".join([e.title, *(x.value for x in e.entities)]).lower()
            if (entity and entity.lower() in hay) or (text and text.lower() in hay):
                out.append(event_to_evidence(self.tenant_id, e))
        return self._reg(out[:limit])

    def get_asset_context(self, entity_value: str) -> list[Evidence]:
        self.calls.append(("get_asset_context", {"entity_value": entity_value}))
        a = self.assets.get(entity_value.lower())
        if a is None:
            return []
        ev = Evidence(
            id=make_id(self.tenant_id, "asset", a.value), tenant_id=self.tenant_id, source_type="asset", source_ref=a.value,
            title=f"Asset {a.value}", snippet=f"{a.kind} {a.value} criticality={a.criticality} labels={a.labels}",
            fields={"value": a.value, "kind": a.kind, "criticality": a.criticality, "labels": a.labels},
            observed_at=self.ref, hash=_hash(a.model_dump()),
        )
        return self._reg([ev])

    def lookup_intel(self, indicator: str) -> list[Evidence]:
        self.calls.append(("lookup_intel", {"indicator": indicator}))
        out = []
        for o in self.intel.lookup(indicator):
            expired = o.expiry is not None and o.expiry < self.ref
            out.append(
                Evidence(
                    id=make_id(self.tenant_id, "intel", f"{o.source}|{normalize_indicator(o.indicator)}"),
                    tenant_id=self.tenant_id, source_type="intel", source_ref=o.indicator,
                    title=f"Intel {o.indicator} ({o.source})", snippet=o.summary or "",
                    fields={
                        "indicator": o.indicator, "type": o.type, "source": o.source, "confidence": o.confidence,
                        "last_seen": o.last_seen.isoformat() if o.last_seen else None, "tlp": o.tlp, "expired": expired,
                    },
                    observed_at=self.ref, hash=_hash(o.model_dump(mode="json")),
                )
            )
        return self._reg(out)

    def search_knowledge(self, query: str, limit: int = 8) -> list[Evidence]:
        self.calls.append(("search_knowledge", {"query": query, "limit": limit}))
        res = self.retriever.search(tenant_id=self.tenant_id, query=query, limit=limit)
        evs = [
            Evidence(
                id=make_id(self.tenant_id, "runbook", h.chunk_id), tenant_id=self.tenant_id, source_type="runbook",
                source_ref=h.doc_id, title=h.title, snippet=h.text[:300],
                fields={"doc_id": h.doc_id, "section": h.section, "rank": h.rank, "ranks": h.ranks},
                observed_at=self.ref, hash=_hash(h.text),
            )
            for h in res.hits
        ]
        return self._reg(evs)

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        self.calls.append(("get_evidence", {"evidence_id": evidence_id}))
        e = self.registry.get(evidence_id)
        return e if e is not None and e.tenant_id == self.tenant_id else None
