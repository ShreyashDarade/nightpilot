"""BM25, dense embedders, and Reciprocal Rank Fusion. Pure Python so the lexical path has no heavy deps."""

from __future__ import annotations

import hashlib
import math
import os
from collections import Counter
from typing import Protocol

from .text import Chunk, tokenize


class BM25Index:
    def __init__(self, chunks: list[Chunk], *, k1: float = 1.5, b: float = 0.75) -> None:
        self.chunks = chunks
        self.k1, self.b = k1, b
        self._tf: list[Counter[str]] = []
        self._len: list[int] = []
        df: Counter[str] = Counter()
        for c in chunks:
            # title and section are part of the lexical surface; weight them by repeating once
            toks = tokenize(f"{c.title} {c.section} {c.text}") + tokenize(c.title)
            tf = Counter(toks)
            self._tf.append(tf)
            self._len.append(len(toks))
            df.update(tf.keys())
        n = len(chunks)
        self._avg = (sum(self._len) / n) if n else 0.0
        self._idf = {t: math.log(1 + (n - d + 0.5) / (d + 0.5)) for t, d in df.items()}

    def search(self, query: str, limit: int, allowed: set[int] | None = None) -> list[tuple[int, float]]:
        """Rank chunks (by index). `allowed` restricts candidates BEFORE scoring (exact filters)."""
        q = Counter(tokenize(query))
        scores: list[tuple[int, float]] = []
        for i, tf in enumerate(self._tf):
            if allowed is not None and i not in allowed:
                continue
            s = 0.0
            for term, qn in q.items():
                f = tf.get(term)
                if not f:
                    continue
                denom = f + self.k1 * (1 - self.b + self.b * self._len[i] / (self._avg or 1.0))
                s += self._idf.get(term, 0.0) * f * (self.k1 + 1) / denom * (1 + 0.1 * (qn - 1))
            if s > 0:
                scores.append((i, s))
        scores.sort(key=lambda x: (-x[1], x[0]))
        return scores[:limit]


class Embedder(Protocol):
    name: str

    def embed(self, texts: list[str]) -> list[list[float]]: ...


class HashingEmbedder:
    """Dependency-free dense stand-in (hashed character n-grams). Used for tests and as an explicit option;
    NOT a semantic model. Real deployments use SentenceTransformerEmbedder when installed."""

    def __init__(self, dim: int = 256) -> None:
        self.dim = dim
        self.name = f"hashing-ngram-{dim}"

    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for t in texts:
            v = [0.0] * self.dim
            s = " ".join(tokenize(t))
            for n in (3, 4):
                for i in range(len(s) - n + 1):
                    h = int.from_bytes(hashlib.blake2b(s[i : i + n].encode(), digest_size=4).digest(), "big")
                    v[h % self.dim] += 1.0 if (h >> 31) & 1 else -1.0
            norm = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append([x / norm for x in v])
        return out


# Pinned small model; the revision pin is applied when set (TRIAGEPILOT_EMBED_REVISION) so artifacts are reviewable.
DEFAULT_ST_MODEL = "sentence-transformers/all-MiniLM-L6-v2"


class SentenceTransformerEmbedder:
    """Loads weights from local disk only (a bundled path or the pre-fetched cache): no network at run time.

    Pre-fetch at image build time with `python -m triagepilot.retrieval.prefetch`; point TRIAGEPILOT_EMBED_MODEL_PATH at a
    bundled directory to skip the hub cache. If the weights are absent, construction fails and callers fall back
    to lexical-only retrieval.
    """

    def __init__(self, model: str = DEFAULT_ST_MODEL, revision: str | None = None, *, allow_download: bool = False) -> None:
        from sentence_transformers import SentenceTransformer  # optional dependency

        path = os.getenv("TRIAGEPILOT_EMBED_MODEL_PATH")
        self._m = SentenceTransformer(path or model, revision=None if path else revision, local_files_only=not allow_download)
        self.name = f"st:{model}" + (f"@{revision}" if revision else "") + (":bundled" if path else "")

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [list(map(float, v)) for v in self._m.encode(texts, normalize_embeddings=True)]


def try_sentence_transformers(model: str = DEFAULT_ST_MODEL, revision: str | None = None) -> Embedder | None:
    try:
        return SentenceTransformerEmbedder(model, revision)
    except Exception:  # not installed, offline without cached weights, etc. -> lexical-only fallback
        return None


def cosine_rank(qvec: list[float], vecs: list[list[float]], limit: int) -> list[tuple[int, float]]:
    scored = [(i, sum(a * b for a, b in zip(qvec, v, strict=False))) for i, v in enumerate(vecs)]
    scored = [x for x in scored if x[1] > 0.0]
    scored.sort(key=lambda x: (-x[1], x[0]))
    return scored[:limit]


def rrf_fuse(rankings: dict[str, list[str]], *, k: int = 60) -> list[tuple[str, float]]:
    """Reciprocal Rank Fusion: score(d) = sum_over_rankers 1 / (k + rank). Ties break on id for determinism."""
    fused: dict[str, float] = {}
    for ranked_ids in rankings.values():
        for rank, cid in enumerate(ranked_ids, start=1):
            fused[cid] = fused.get(cid, 0.0) + 1.0 / (k + rank)
    return sorted(fused.items(), key=lambda x: (-x[1], x[0]))


class EmbedderUnavailable(RuntimeError):
    """The embedding service did not answer usefully (down, timed out, wrong model, malformed reply). Callers fall back to lexical-only and say so."""


class OllamaEmbedder:
    """Dense vectors from a local Ollama (`POST /api/embed`), default model ``nomic-embed-text``. Stdlib only, no redirects, bounded by a timeout.

    ``name`` is what the retrieval version stamp shows (``dense:nomic-embed-text``). Any failure raises :class:`EmbedderUnavailable`; this class never
    returns made-up vectors. nomic-embed-text expects task prefixes, so documents and queries are embedded differently (``embed`` / ``embed_query``).
    """

    def __init__(self, base_url: str, model: str = "nomic-embed-text", *, timeout: float = 10.0, batch: int = 32) -> None:
        if not base_url.lower().startswith(("http://", "https://")):
            raise ValueError("Ollama URL must be http(s)")
        self.base_url = base_url.rstrip("/")
        self.model, self.timeout, self.batch = model, timeout, max(1, batch)
        self.name = f"dense:{model}"

    def _post(self, texts: list[str]) -> list[list[float]]:
        import json
        import urllib.error
        import urllib.request

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):  # noqa: ANN002, ANN003
                return None

        req = urllib.request.Request(f"{self.base_url}/api/embed", data=json.dumps({"model": self.model, "input": texts}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.build_opener(_NoRedirect).open(req, timeout=self.timeout) as r:
                body = json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as exc:  # URLError and timeouts are OSError; bad JSON is ValueError
            raise EmbedderUnavailable(f"ollama embed failed: {type(exc).__name__}") from exc
        vecs = body.get("embeddings") if isinstance(body, dict) else None
        if not isinstance(vecs, list) or len(vecs) != len(texts) or not all(isinstance(v, list) and v for v in vecs):
            raise EmbedderUnavailable("ollama embed returned an unexpected shape")
        out = []
        for v in vecs:
            try:
                f = [float(x) for x in v]
            except (TypeError, ValueError) as exc:
                raise EmbedderUnavailable("ollama embed returned non-numeric values") from exc
            norm = math.sqrt(sum(x * x for x in f)) or 1.0
            out.append([x / norm for x in f])
        return out

    def _embed(self, texts: list[str], prefix: str) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), self.batch):
            out.extend(self._post([prefix + t for t in texts[i : i + self.batch]]))
        return out

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self._embed(texts, "search_document: ")

    def embed_query(self, query: str) -> list[float]:
        return self._embed([query], "search_query: ")[0]


def ollama_embedder_from_env() -> OllamaEmbedder | None:
    """Configured by env only: TRIAGEPILOT_OLLAMA_URL (or TP_OLLAMA_URL), TRIAGEPILOT_EMBED_OLLAMA_MODEL, TRIAGEPILOT_EMBED_TIMEOUT. None when no URL is set."""
    url = os.getenv("TRIAGEPILOT_OLLAMA_URL") or os.getenv("TP_OLLAMA_URL")
    if not url or os.getenv("TRIAGEPILOT_DENSE", "auto").lower() == "off":
        return None
    try:
        return OllamaEmbedder(url, os.getenv("TRIAGEPILOT_EMBED_OLLAMA_MODEL") or "nomic-embed-text", timeout=float(os.getenv("TRIAGEPILOT_EMBED_TIMEOUT") or "10"))
    except ValueError:
        return None
