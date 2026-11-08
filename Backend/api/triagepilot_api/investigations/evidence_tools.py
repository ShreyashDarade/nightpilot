"""Tenant-bound, run-scoped, read-only EvidenceTools (spec 3.3; AGENTIC_THREATS Phase 1).

Two layers:

* :class:`EvidenceService` - trusted, server-side. Bound to one (tenant, run, alert). Opens short
  tenant-scoped sessions per call, so no transaction is held while a model runs. It persists the
  evidence it mints on behalf of the run; the worker never writes anything itself.
* :class:`ScopedEvidenceTools` - what the investigation workflow receives. Every call re-verifies the
  per-run token (signature, type, tenant, run, scope, *expiry*) and that the run is still active
  (not cancelled/finished), so cancellation and deadlines stop new tool calls (FR-008).

Runs share nothing writable: run-derived evidence rows are namespaced by run id, and
``get_evidence`` only returns evidence registered in the calling run.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from triagepilot.authz import RunTokenError, decode_run_token
from triagepilot.retrieval import Document, KnowledgeSearch, OllamaEmbedder
from triagepilot.telemetry import canonical_json, utcnow
from triagepilot_api.core.config import get_settings, run_token_secret
from triagepilot_api.core.serializers import evidence_out
from triagepilot_api.db.base import tenant_session
from triagepilot_api.db.models import (
    AlertRow,
    AssetRow,
    EvidenceRow,
    IncidentRow,
    InvestigationRunRow,
    KnowledgeDocRow,
    NormalizedEventRow,
    RunEvidenceRow,
)
from triagepilot_api.intake.pipeline import Enrichment, IdFactory
from triagepilot_api.trust import audit
from triagepilot_schemas import Evidence

log = logging.getLogger("triagepilot.tools")
MAX_RESULTS = 100


class ToolDenied(PermissionError):
    """The tool call was refused (bad/expired token, inactive run, wrong scope)."""


class ToolOutOfScope(ToolDenied):
    """The run token is valid but the request names an alert outside what this run may read (its own alert, or one in the same live incident)."""


def _hash(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


_KNOWLEDGE: KnowledgeSearch | None = None
_KNOWLEDGE_LOCK = threading.Lock()


def _knowledge_search() -> KnowledgeSearch:
    """One retriever per process: the embedder (if installed) is loaded once, and indexes are cached per tenant and corpus."""
    global _KNOWLEDGE
    with _KNOWLEDGE_LOCK:
        if _KNOWLEDGE is None:
            settings = get_settings()  # configured from Settings only (no TRIAGEPILOT_* env in the API): TP_OLLAMA_URL and TP_EMBED_MODEL
            url = settings.ollama_url
            model = settings.embed_model
            # no URL = lexical-only, stated in every version stamp; with a URL the dense half is used while Ollama answers and dropped (stamped) while it does not
            _KNOWLEDGE = KnowledgeSearch(embedder=OllamaEmbedder(url, model) if url else None)
        return _KNOWLEDGE


class EvidenceService:
    def __init__(self, tenant_id: str, run_id: str, alert_id: str, enrich: Enrichment, ids: IdFactory | None = None):
        self.tenant_id, self.run_id, self.alert_id = tenant_id, run_id, alert_id
        self.enrich = enrich
        self.ids = ids or IdFactory()

    # ---- run state ----------------------------------------------------------
    def _ensure_active(self, db: Session) -> None:
        run = db.execute(
            select(InvestigationRunRow).where(
                InvestigationRunRow.tenant_id == self.tenant_id, InvestigationRunRow.id == self.run_id
            )
        ).scalar_one_or_none()
        if run is None or run.status not in {"queued", "running"} or run.cancel_requested:
            raise ToolDenied("run is not active")

    def _register(self, db: Session, row: EvidenceRow) -> Evidence:
        exists = db.execute(
            select(RunEvidenceRow.id).where(
                RunEvidenceRow.tenant_id == self.tenant_id, RunEvidenceRow.run_id == self.run_id,
                RunEvidenceRow.evidence_id == row.id,
            )
        ).first()
        if not exists:
            db.add(RunEvidenceRow(tenant_id=self.tenant_id, run_id=self.run_id, evidence_id=row.id))
        out = evidence_out(row)
        out.run_id = self.run_id
        return out

    def _run_scoped(self, db: Session, source_type: str, key: str, title: str, snippet: str, fields: dict[str, Any],
                    provenance: str = "observed") -> Evidence:
        ref = f"{self.run_id}:{key}"
        row = db.execute(
            select(EvidenceRow).where(
                EvidenceRow.tenant_id == self.tenant_id, EvidenceRow.source_type == source_type, EvidenceRow.source_ref == ref
            )
        ).scalar_one_or_none()
        if row is None:
            now = utcnow()
            row = EvidenceRow(
                id=self.ids.new("ev", self.tenant_id), tenant_id=self.tenant_id, source_type=source_type, source_ref=ref,
                title=title[:400], snippet=snippet[:480], fields=fields, observed_at=now, hash=_hash(fields),
                alert_id=None, access_label="default", provenance=provenance, created_at=now,
            )
            db.add(row)
            db.flush()
        return self._register(db, row)

    def _event_evidence(self, db: Session, event_ids: list[str]) -> list[Evidence]:
        if not event_ids:
            return []
        rows = db.execute(
            select(EvidenceRow).where(
                EvidenceRow.tenant_id == self.tenant_id, EvidenceRow.source_type == "event",
                EvidenceRow.source_ref.in_(event_ids),
            ).order_by(EvidenceRow.observed_at)
        ).scalars().all()
        return [self._register(db, r) for r in rows]

    def _incident_alert_ids(self, db: Session) -> set[str]:
        """Alerts a run may read besides its own: the members of the (non-merged) incident that contains the run's alert (least privilege: F3)."""
        out: set[str] = set()
        for ids in db.execute(select(IncidentRow.alert_ids).where(IncidentRow.tenant_id == self.tenant_id, IncidentRow.status != "merged")).scalars():
            if self.alert_id in (ids or []):
                out.update(ids)
        return out

    # ---- tool operations (all tenant filtered; tenant hints in args are never honoured) ----------
    def get_alert_events(self, alert_id: str) -> list[Evidence]:
        with tenant_session(self.tenant_id) as db:
            self._ensure_active(db)
            alert = db.execute(select(AlertRow.id).where(AlertRow.tenant_id == self.tenant_id, AlertRow.id == alert_id)).first()
            if alert is None:
                return []
            if alert_id != self.alert_id and alert_id not in self._incident_alert_ids(db):
                raise ToolOutOfScope("alert is outside this run's scope")
            ids = db.execute(
                select(NormalizedEventRow.id).where(
                    NormalizedEventRow.tenant_id == self.tenant_id, NormalizedEventRow.alert_id == alert_id
                ).order_by(NormalizedEventRow.event_time).limit(MAX_RESULTS)
            ).scalars().all()
            return self._event_evidence(db, list(ids))

    def search_events(self, *, entity: str | None, text: str | None, window_minutes: int, limit: int) -> list[Evidence]:
        limit = max(1, min(int(limit), MAX_RESULTS))
        with tenant_session(self.tenant_id) as db:
            self._ensure_active(db)
            anchor = db.execute(
                select(AlertRow.first_seen, AlertRow.last_seen).where(
                    AlertRow.tenant_id == self.tenant_id, AlertRow.id == self.alert_id
                )
            ).first()
            q = select(NormalizedEventRow.id).where(NormalizedEventRow.tenant_id == self.tenant_id)
            if anchor:
                w = timedelta(minutes=max(1, min(int(window_minutes), 7 * 24 * 60)))
                q = q.where(NormalizedEventRow.event_time >= anchor.first_seen - w, NormalizedEventRow.event_time <= anchor.last_seen + w)
            if entity:
                q = q.where(NormalizedEventRow.search_text.like(f"%{_like(entity.lower())}%", escape="\\"))
            if text:
                q = q.where(NormalizedEventRow.search_text.like(f"%{_like(text.lower())}%", escape="\\"))
            ids = db.execute(q.order_by(NormalizedEventRow.event_time).limit(limit)).scalars().all()
            return self._event_evidence(db, list(ids))

    def get_asset_context(self, entity_value: str) -> list[Evidence]:
        with tenant_session(self.tenant_id) as db:
            self._ensure_active(db)
            rows = db.execute(
                select(AssetRow).where(AssetRow.tenant_id == self.tenant_id, AssetRow.value == entity_value)
            ).scalars().all()
            out = []
            for a in rows:
                fields = {"kind": a.kind, "value": a.value, "criticality": a.criticality, "labels": a.labels,
                          "owner": a.owner, "source": a.source, "updated_at": a.updated_at.isoformat()}
                out.append(self._run_scoped(
                    db, "asset" if a.kind == "host" else "identity", f"asset:{a.id}",
                    f"Asset context: {a.value}", f"{a.kind} {a.value} criticality={a.criticality} labels={','.join(a.labels)}",
                    fields,
                ))
            return out

    def lookup_intel(self, indicator: str) -> list[Evidence]:
        with tenant_session(self.tenant_id) as db:
            self._ensure_active(db)
            out = []
            for o in self.enrich.intel.lookup(indicator.strip()):
                fields = o.model_dump(mode="json")
                out.append(self._run_scoped(
                    db, "intel", f"intel:{o.source}:{o.indicator}", f"Threat intel: {o.indicator} ({o.source})",
                    f"{o.indicator} confidence={o.confidence} {o.summary or ''}", fields,
                ))
            return out

    def search_knowledge(self, query: str, limit: int) -> list[Evidence]:
        """Hybrid retrieval (BM25 + dense when an embedder is loaded, fused with RRF) over this tenant's documents and the global runbooks.
        Every evidence record carries the retrieval version that ranked it, so a run is stamped with what really ran."""
        limit = max(1, min(int(limit), 20))
        search = _knowledge_search()
        with tenant_session(self.tenant_id) as db:
            self._ensure_active(db)
            rows = db.execute(
                select(KnowledgeDocRow).where(KnowledgeDocRow.tenant_id.in_([self.tenant_id, "global"]))
            ).scalars().all()  # tenant filter applied BEFORE ranking (and again inside the retriever)
            docs = [Document(id=d.id, tenant_id=d.tenant_id, title=d.title, text=d.text, kind=d.kind, metadata=dict(d.doc_metadata or {})) for d in rows]
            result = search.search(tenant_id=self.tenant_id, docs=docs, query=query, limit=limit)
            version = result.record["config"]["version"]  # what THIS search really used (lexical-only when the embedder was down)
            out = []
            for h in result.hits:
                title = h.title if h.section == h.title else f"{h.title}: {h.section}"
                fields = {"doc_id": h.doc_id, "chunk_id": h.chunk_id, "kind": h.kind, "title": h.title, "section": h.section, "text": h.text[:2000],
                          "score": h.score, "rank": h.rank, "ranks": h.ranks, "retrieval_version": version, "metadata": h.metadata}
                out.append(self._run_scoped(db, "runbook", f"kb:{h.chunk_id}", title, h.text[:300], fields, "observed"))
            return out

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        with tenant_session(self.tenant_id) as db:
            self._ensure_active(db)
            row = db.execute(
                select(EvidenceRow)
                .join(RunEvidenceRow, RunEvidenceRow.evidence_id == EvidenceRow.id)
                .where(
                    EvidenceRow.tenant_id == self.tenant_id, EvidenceRow.id == evidence_id,
                    RunEvidenceRow.tenant_id == self.tenant_id, RunEvidenceRow.run_id == self.run_id,
                )
            ).scalar_one_or_none()
            if row is None:
                return None
            out = evidence_out(row)
            out.run_id = self.run_id
            return out


def _like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class ScopedEvidenceTools:
    """The EvidenceTools implementation handed to the investigation workflow."""

    def __init__(self, service: EvidenceService, token: str):
        self._svc = service
        self._token = token

    def _authorize(self, op: str) -> None:
        try:
            claims = decode_run_token(self._token, secret=run_token_secret())
        except RunTokenError as exc:
            self._deny(op, str(exc))
            raise ToolDenied("run credential rejected") from exc
        if (claims.tenant_id, claims.run_id) != (self._svc.tenant_id, self._svc.run_id):
            self._deny(op, "scope mismatch")
            raise ToolDenied("run credential rejected")

    def _deny(self, op: str, reason: str) -> None:
        log.warning("tool denied run=%s op=%s reason=%s", self._svc.run_id, op, reason)
        audit.record_independent(
            tenant_id=self._svc.tenant_id, actor=f"run:{self._svc.run_id}", action="investigation.tool_denied",
            resource=f"run:{self._svc.run_id}", correlation_id=self._svc.run_id, result="denied",
            details={"op": op, "reason": reason},
        )

    def _call(self, op: str, fn: Any, *a: Any, **kw: Any) -> Any:
        self._authorize(op)
        try:
            return fn(*a, **kw)
        except ToolOutOfScope:
            self._deny(op, "alert outside run scope")
            raise
        except ToolDenied:
            self._deny(op, "run not active")
            raise

    def get_alert_events(self, alert_id: str) -> list[Evidence]:
        return self._call("get_alert_events", self._svc.get_alert_events, alert_id)

    def search_events(self, *, entity: str | None = None, text: str | None = None, window_minutes: int = 60,
                      limit: int = 50) -> list[Evidence]:
        return self._call("search_events", self._svc.search_events, entity=entity, text=text,
                          window_minutes=window_minutes, limit=limit)

    def get_asset_context(self, entity_value: str) -> list[Evidence]:
        return self._call("get_asset_context", self._svc.get_asset_context, entity_value)

    def lookup_intel(self, indicator: str) -> list[Evidence]:
        return self._call("lookup_intel", self._svc.lookup_intel, indicator)

    def search_knowledge(self, query: str, limit: int = 8) -> list[Evidence]:
        return self._call("search_knowledge", self._svc.search_knowledge, query, limit)

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        return self._call("get_evidence", self._svc.get_evidence, evidence_id)
