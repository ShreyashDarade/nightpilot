"""Hybrid retrieval over runbooks and approved prior cases."""

from .index import (
    EmbedderUnavailable,
    HashingEmbedder,
    OllamaEmbedder,
    SentenceTransformerEmbedder,
    ollama_embedder_from_env,
    rrf_fuse,
    try_sentence_transformers,
)
from .knowledge_search import KnowledgeSearch
from .retriever import GLOBAL_TENANT, Hit, HybridRetriever, RetrievalResult
from .runbooks import bundled_runbooks
from .text import Chunk, Document, chunk_document, tokenize

__all__ = [
    "GLOBAL_TENANT",
    "Chunk",
    "Document",
    "EmbedderUnavailable",
    "HashingEmbedder",
    "Hit",
    "HybridRetriever",
    "KnowledgeSearch",
    "OllamaEmbedder",
    "RetrievalResult",
    "SentenceTransformerEmbedder",
    "chunk_document",
    "bundled_runbooks",
    "ollama_embedder_from_env",
    "rrf_fuse",
    "tokenize",
    "try_sentence_transformers",
]
