"""Hybrid retriever: exact filters -> BM25 + dense -> RRF (spec 6.3).

Tenant scoping happens before anything is ranked: only chunks owned by the caller's tenant or by the
shared "global" tenant (bundled runbooks) are ever scored. IDF statistics are computed over that scope too,
so one tenant's content cannot influence another tenant's ranking.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Literal

from .index import (
    BM25Index,
    Embedder,
    cosine_rank,
    ollama_embedder_from_env,
    rrf_fuse,
    try_sentence_transformers,
)
from .text import Chunk, Document, chunk_document

GLOBAL_TENANT = "global"
RETRIEVAL_VERSION_BASE = "hybrid-rrf-1"


@dataclass
class Hit:
    chunk_id: str
    doc_id: str
    title: str
    section: str
    text: str
    kind: str
    score: float
    rank: int
    ranks: dict[str, int]  # per-method rank, e.g. {"bm25": 1, "dense": 4}
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class RetrievalResult:
    hits: list[Hit]
    record: dict[str, Any]  # candidate ids/ranks/config for reproducibility (spec 6.3)


class _Scope:
    def __init__(self, chunks: list[Chunk], embedder: Embedder | None) -> None:
        self.chunks = chunks
        self.bm25 = BM25Index(chunks)
        self.vecs = embedder.embed([f"{c.title}. {c.section}. {c.text}" for c in chunks]) if embedder and chunks else []


class HybridRetriever:
    def __init__(
        self,
        documents: list[Document] | tuple[Document, ...] = (),
        *,
        embedder: Embedder | None | Literal["auto"] = "auto",
        rrf_k: int = 60,
        candidates: int = 30,
        max_chunks_per_doc: int = 2,
    ) -> None:
        if embedder == "auto":
            embedder = None if os.getenv("TRIAGEPILOT_DENSE", "auto").lower() == "off" else _auto_embedder()
        self.embedder: Embedder | None = embedder  # type: ignore[assignment]
        self.rrf_k = rrf_k
        self.candidates = candidates
        self.max_chunks_per_doc = max_chunks_per_doc
        self._docs: dict[str, Document] = {}
        self._chunks: list[Chunk] = []
        self._scopes: dict[str, _Scope] = {}
        self.add(list(documents))

    # ---- corpus

    def add(self, docs: list[Document]) -> None:
        for d in docs:
            self._docs[d.id] = d
        self._rebuild_chunks()

    def remove(self, doc_id: str) -> None:
        self._docs.pop(doc_id, None)
        self._rebuild_chunks()

    def _rebuild_chunks(self) -> None:
        self._chunks = [c for d in self._docs.values() for c in chunk_document(d)]
        self._scopes.clear()

    def get(self, doc_id: str, tenant_id: str) -> Document | None:
        """Re-check ownership when loading a record for citation (spec 6.3)."""
        d = self._docs.get(doc_id)
        return d if d is not None and d.tenant_id in (tenant_id, GLOBAL_TENANT) else None

    # ---- config

    @property
    def version(self) -> str:
        dense = self.embedder.name if self.embedder else "lexical-only"
        return f"{RETRIEVAL_VERSION_BASE}/bm25+{dense}"

    @property
    def config(self) -> dict[str, Any]:
        return {
            "version": self.version, "fusion": "rrf", "rrf_k": self.rrf_k, "candidates": self.candidates,
            "max_chunks_per_doc": self.max_chunks_per_doc, "dense": self.embedder.name if self.embedder else None,
            "reranker": None,
        }

    # ---- search

    def _scope(self, tenant_id: str) -> _Scope:
        sc = self._scopes.get(tenant_id)
        if sc is None:
            chunks = [c for c in self._chunks if c.tenant_id in (tenant_id, GLOBAL_TENANT)]
            sc = self._scopes[tenant_id] = _Scope(chunks, self.embedder)
        return sc

    def search(
        self, *, tenant_id: str, query: str, limit: int = 8, filters: dict[str, Any] | None = None
    ) -> RetrievalResult:
        if not tenant_id or tenant_id == GLOBAL_TENANT:
            raise ValueError("a concrete tenant_id is required")
        filters = filters or {}
        sc = self._scope(tenant_id)
        allowed = {i for i, c in enumerate(sc.chunks) if _passes(c, filters)}

        n = self.candidates
        bm = [(i, s) for i, s in sc.bm25.search(query, n, allowed)]
        dense: list[tuple[int, float]] = []
        if self.embedder and sc.vecs:
            idxs = sorted(allowed)
            embed_query = getattr(self.embedder, "embed_query", None)
            qv = embed_query(query) if embed_query else self.embedder.embed([query])[0]
            dense = [(idxs[j], s) for j, s in cosine_rank(qv, [sc.vecs[i] for i in idxs], n)]

        rankings = {"bm25": [sc.chunks[i].id for i, _ in bm]}
        if self.embedder:
            rankings["dense"] = [sc.chunks[i].id for i, _ in dense]
        fused = rrf_fuse(rankings, k=self.rrf_k)

        by_id = {c.id: c for c in sc.chunks}
        rank_of = {m: {cid: r for r, cid in enumerate(ids, start=1)} for m, ids in rankings.items()}
        hits: list[Hit] = []
        per_doc: dict[str, int] = {}
        for cid, s in fused:
            c = by_id[cid]
            if per_doc.get(c.doc_id, 0) >= self.max_chunks_per_doc:
                continue
            per_doc[c.doc_id] = per_doc.get(c.doc_id, 0) + 1
            hits.append(
                Hit(
                    chunk_id=cid, doc_id=c.doc_id, title=c.title, section=c.section, text=c.text, kind=c.kind,
                    score=round(s, 6), rank=len(hits) + 1,
                    ranks={m: r[cid] for m, r in rank_of.items() if cid in r}, metadata=dict(c.metadata),
                )
            )
            if len(hits) >= limit:
                break

        record = {
            "config": self.config, "tenant_id": tenant_id, "query": query, "filters": filters,
            "scope_chunks": len(sc.chunks), "eligible_chunks": len(allowed),
            "candidates": {
                "bm25": [{"id": sc.chunks[i].id, "rank": r, "score": round(s, 6)} for r, (i, s) in enumerate(bm, 1)],
                "dense": [{"id": sc.chunks[i].id, "rank": r, "score": round(s, 6)} for r, (i, s) in enumerate(dense, 1)],
            },
            "fused": [{"id": h.chunk_id, "rank": h.rank, "score": h.score} for h in hits],
        }
        return RetrievalResult(hits=hits, record=record)


def _passes(c: Chunk, filters: dict[str, Any]) -> bool:
    for key, want in filters.items():
        if key == "kind":
            ok = c.kind in (want if isinstance(want, list | tuple | set) else [want])
        elif key == "access_label":
            ok = c.access_label in (want if isinstance(want, list | tuple | set) else [want])
        else:
            have = c.metadata.get(key)
            ok = have in want if isinstance(want, list | tuple | set) else have == want
        if not ok:
            return False
    return True


def _auto_embedder() -> Embedder | None:
    """An Ollama embedder when a URL is configured (reachability is checked per search, with an honest fallback), else sentence-transformers if installed."""
    ollama = ollama_embedder_from_env()
    if ollama is not None:
        return ollama
    try:
        import sentence_transformers  # noqa: F401
    except ImportError:
        return None
    return try_sentence_transformers(revision=os.getenv("TRIAGEPILOT_EMBED_REVISION") or None)
