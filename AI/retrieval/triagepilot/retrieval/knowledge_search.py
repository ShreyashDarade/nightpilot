"""Tenant-scoped knowledge search for a service that keeps its documents in its own store (a database table).

The service loads the rows the caller may see (own tenant + "global") and hands them over as :class:`Document`; this adapter
runs the real :class:`HybridRetriever` (BM25 + optional dense + RRF) over them and reports an honest ``version``: the dense half
is named only when an embedder actually loaded, otherwise the version says ``lexical-only``.

Isolation is enforced twice: the caller filters the query by tenant, and the retriever scopes every index to ``tenant_id`` +
"global" again, so a document owned by another tenant that is passed in by mistake is never scored. Indexes are cached per
(tenant, content fingerprint), so an unchanged corpus is not re-indexed (and not re-embedded) on every call, and an edited
document produces a new fingerprint and a fresh index.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Sequence
from typing import Any, Literal

from .index import Embedder
from .retriever import HybridRetriever, RetrievalResult
from .text import Document

log = logging.getLogger("triagepilot.retrieval")


def fingerprint(docs: Sequence[Document]) -> str:
    h = hashlib.sha256()
    for d in sorted(docs, key=lambda d: d.id):
        for part in (d.id, d.tenant_id, d.kind, d.title, d.text, d.version, d.access_label):
            h.update(part.encode("utf-8", "replace"))
            h.update(b"\x1f")
        h.update(b"\x1e")
    return h.hexdigest()


class KnowledgeSearch:
    """``version`` is what a search would use right now; the version of a SPECIFIC search is in ``result.record["config"]["version"]`` and is the one to stamp.

    When the dense embedder fails (Ollama down, timeout, bad reply) that search runs lexical-only, says so in its version, and the embedder is not tried
    again for ``cooldown`` seconds so a dead service costs one timeout, not one per call.
    """

    def __init__(self, *, embedder: Embedder | None | Literal["auto"] = "auto", cache_size: int = 16, cooldown: float = 30.0, clock: Any = time.monotonic, **retriever_options: Any) -> None:
        self._options = retriever_options
        probe = HybridRetriever((), embedder=embedder, **retriever_options)  # resolves the embedder once (no network); reused by every index
        self._embedder = probe.embedder
        self._lexical_version = HybridRetriever((), embedder=None, **retriever_options).version
        self._cooldown, self._clock, self._down_until = cooldown, clock, 0.0
        self._cache: OrderedDict[tuple[str, str, str], HybridRetriever] = OrderedDict()
        self._cache_size = max(1, cache_size)
        self._lock = threading.Lock()

    def _dense_now(self) -> Embedder | None:
        return self._embedder if self._embedder is not None and self._clock() >= self._down_until else None

    @property
    def version(self) -> str:
        dense = self._dense_now()
        return HybridRetriever((), embedder=dense, **self._options).version if dense is not None else self._lexical_version

    @property
    def dense(self) -> bool:
        return self._dense_now() is not None

    def _retriever(self, tenant_id: str, docs: Sequence[Document], embedder: Embedder | None) -> HybridRetriever:
        key = (tenant_id, fingerprint(docs), embedder.name if embedder is not None else "lexical")
        with self._lock:
            retriever = self._cache.pop(key, None)
            if retriever is None:
                retriever = HybridRetriever(list(docs), embedder=embedder, **self._options)
            self._cache[key] = retriever
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return retriever

    def search(self, *, tenant_id: str, docs: Sequence[Document], query: str, limit: int = 8, filters: dict[str, Any] | None = None) -> RetrievalResult:
        dense = self._dense_now()
        if dense is not None:
            try:
                return self._retriever(tenant_id, docs, dense).search(tenant_id=tenant_id, query=query, limit=limit, filters=filters)
            except Exception as exc:  # noqa: BLE001  any embedder failure: degrade honestly, never fail the investigation
                self._down_until = self._clock() + self._cooldown
                log.warning("dense embedder unavailable (%s); lexical-only for %.0fs", type(exc).__name__, self._cooldown)
        return self._retriever(tenant_id, docs, None).search(tenant_id=tenant_id, query=query, limit=limit, filters=filters)

