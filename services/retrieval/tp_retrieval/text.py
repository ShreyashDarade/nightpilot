"""Tokenizing and heading-based chunking (spec 6.3 chunk policy)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Keep security identifiers whole (T1059.001, CVE-2026-0001, 10.0.0.5, hashes, host-names) AND index their parts.
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:\-]*[A-Za-z0-9]|[A-Za-z0-9]")
_PART = re.compile(r"[A-Za-z0-9]+")
_STOP = frozenset("a an and are as at be by for from has have in is it of on or that the this to was were with".split())


def tokenize(text: str) -> list[str]:
    out: list[str] = []
    for w in _WORD.findall(text.lower()):
        if w not in _STOP:
            out.append(w)
        parts = _PART.findall(w)
        if len(parts) > 1:
            out.extend(p for p in parts if p not in _STOP and len(p) > 1)
    return out


@dataclass
class Document:
    id: str
    tenant_id: str  # "global" = visible to every tenant (bundled runbooks)
    title: str
    text: str
    kind: str = "runbook"  # runbook | prior_case | technique | event_summary
    metadata: dict[str, Any] = field(default_factory=dict)
    version: str = "1"
    access_label: str = "default"


@dataclass
class Chunk:
    id: str  # "<doc id>#<n>"
    doc_id: str
    tenant_id: str
    kind: str
    title: str
    section: str
    text: str
    offset: int
    metadata: dict[str, Any]
    access_label: str


_HEADING = re.compile(r"^(#{1,4})\s+(.*)$", re.M)


def chunk_document(doc: Document, *, max_chars: int = 900) -> list[Chunk]:
    """Split by markdown headings; further split long sections on paragraph boundaries."""
    matches = list(_HEADING.finditer(doc.text))
    sections: list[tuple[str, int, str]] = []
    if not matches:
        sections.append((doc.title, 0, doc.text))
    else:
        if matches[0].start() > 0 and doc.text[: matches[0].start()].strip():
            sections.append((doc.title, 0, doc.text[: matches[0].start()]))
        for i, m in enumerate(matches):
            end = matches[i + 1].start() if i + 1 < len(matches) else len(doc.text)
            sections.append((m.group(2).strip(), m.start(), doc.text[m.end():end]))
    chunks: list[Chunk] = []
    for title, offset, body in sections:
        body = body.strip()
        if not body:
            continue
        pieces = [body]
        if len(body) > max_chars:
            pieces, cur = [], ""
            for para in re.split(r"\n\s*\n", body):
                if cur and len(cur) + len(para) > max_chars:
                    pieces.append(cur.strip())
                    cur = ""
                cur += para + "\n\n"
            if cur.strip():
                pieces.append(cur.strip())
        for p in pieces:
            chunks.append(
                Chunk(
                    id=f"{doc.id}#{len(chunks)}", doc_id=doc.id, tenant_id=doc.tenant_id, kind=doc.kind,
                    title=doc.title, section=title, text=p, offset=offset,
                    metadata=dict(doc.metadata), access_label=doc.access_label,
                )
            )
    return chunks
