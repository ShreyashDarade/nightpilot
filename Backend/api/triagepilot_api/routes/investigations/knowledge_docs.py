"""Knowledge documents (runbooks, approved case notes, reference text) that the investigation's ``search_knowledge`` tool retrieves from: admin API.

* ``POST   /v1/knowledge-docs``        add a document to the caller's tenant. A document whose text is already in the tenant is a 409 that names the existing id (so a loader
                                       that runs twice is harmless), never a second copy.
* ``GET    /v1/knowledge-docs``        the tenant's documents and the shared ones, newest first, without the text. ``meta.next_cursor`` pages (the platform envelope's cursor).
* ``GET    /v1/knowledge-docs/{id}``   one document with its text.
* ``DELETE /v1/knowledge-docs/{id}``   remove one of the tenant's own documents (204).

Administrators only (``knowledge:manage``). Tenant isolation is the database's: a tenant writes only rows of its own tenant (row level security refuses anything else, and a
shared ``global`` row is read-only here), another tenant's id is a 404 exactly like a missing one. Every create and delete is audited (type, size, hash, never the text).
Shared (``global``) documents are loaded by the operator command ``python -m triagepilot_api.tenancy.knowledge_import``, not through this API.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import or_, select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.models import KnowledgeDocRow
from triagepilot_api.routes.helpers import Cursor, decode_cursor, ok, paginate

router = APIRouter(route_class=UnitOfWorkRoute, tags=["knowledge"])

GLOBAL = "global"
MAX_TEXT = 200_000
MAX_METADATA_BYTES = 8 * 1024
DocKind = Literal["runbook", "case_note", "reference"]


class KnowledgeDocCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=300)
    text: str = Field(min_length=1, max_length=MAX_TEXT)
    kind: DocKind
    metadata: dict[str, Any] = Field(default_factory=dict, description="free-form labels (source, version, tags...), at most 8 KB when serialized")

    @field_validator("title")
    @classmethod
    def _title_is_text(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("title must not be blank")
        return v

    @field_validator("text")
    @classmethod
    def _text_is_not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("text must not be blank")
        return v

    @field_validator("metadata")
    @classmethod
    def _metadata_is_small(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(v, separators=(",", ":"), ensure_ascii=False).encode()) > MAX_METADATA_BYTES:
            raise ValueError(f"metadata must be at most {MAX_METADATA_BYTES} bytes")
        return v


class KnowledgeDoc(BaseModel):
    """A document as listed: everything but the text."""

    id: str
    title: str
    kind: DocKind
    metadata: dict[str, Any]
    text_sha256: str
    created_at: datetime
    created_by: str | None
    scope: Literal["tenant", "global"] = Field(description="'global' documents are shared by every tenant and read-only here")


class KnowledgeDocFull(KnowledgeDoc):
    text: str


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _scope(row: KnowledgeDocRow) -> str:
    return "global" if row.tenant_id == GLOBAL else "tenant"


def _summary(row: KnowledgeDocRow) -> KnowledgeDoc:
    return KnowledgeDoc(id=row.id, title=row.title, kind=row.kind, metadata=row.doc_metadata or {}, text_sha256=row.text_sha256, created_at=row.created_at,
                        created_by=row.created_by, scope=_scope(row))  # type: ignore[arg-type]


def _full(row: KnowledgeDocRow) -> KnowledgeDocFull:
    return KnowledgeDocFull(**_summary(row).model_dump(), text=row.text)


def _visible(ctx: RequestContext):  # noqa: ANN202
    return or_(KnowledgeDocRow.tenant_id == ctx.tenant_id, KnowledgeDocRow.tenant_id == GLOBAL)


@router.post("/knowledge-docs", response_model=Envelope[KnowledgeDoc], status_code=201)
def create_knowledge_doc(body: KnowledgeDocCreate, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.KNOWLEDGE_MANAGE, "knowledge_docs")
    digest = sha256_of(body.text)
    existing = ctx.db.execute(select(KnowledgeDocRow.id).where(KnowledgeDocRow.tenant_id == ctx.tenant_id, KnowledgeDocRow.text_sha256 == digest)).scalar_one_or_none()
    if existing is not None:
        raise ApiError("CONFLICT", "a document with this text already exists in this tenant", [{"existing_id": existing}])
    row = KnowledgeDocRow(id=new_id("kdoc"), tenant_id=ctx.tenant_id, title=body.title, text=body.text, kind=body.kind, doc_metadata=body.metadata, text_sha256=digest,
                          created_at=utcnow(), created_by=ctx.user_id)
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("knowledge_doc.create", f"knowledge_doc:{row.id}", {"kind": row.kind, "title": row.title[:120], "chars": len(row.text), "text_sha256": digest})
    return ok(ctx, _summary(row))


@router.get("/knowledge-docs", response_model=Envelope[list[KnowledgeDoc]])
def list_knowledge_docs(
    ctx: RequestContext = Depends(current), kind: DocKind | None = None, limit: int = Query(50, ge=1, le=200), cursor: Cursor = None,
):
    ctx.require(Permission.KNOWLEDGE_MANAGE, "knowledge_docs")
    offset = decode_cursor(cursor)
    stmt = select(KnowledgeDocRow).where(_visible(ctx))
    if kind is not None:
        stmt = stmt.where(KnowledgeDocRow.kind == kind)
    rows = list(ctx.db.execute(stmt.order_by(KnowledgeDocRow.created_at.desc(), KnowledgeDocRow.id).offset(offset).limit(limit + 1)).scalars())
    page, nxt = paginate(rows, offset, limit)
    return ok(ctx, [_summary(r) for r in page], nxt)


def _get(ctx: RequestContext, doc_id: str) -> KnowledgeDocRow:
    row = ctx.db.execute(select(KnowledgeDocRow).where(KnowledgeDocRow.id == doc_id, _visible(ctx))).scalar_one_or_none()
    if row is None:  # missing and other-tenant are the same answer
        raise not_found("knowledge document")
    return row


@router.get("/knowledge-docs/{doc_id}", response_model=Envelope[KnowledgeDocFull])
def get_knowledge_doc(doc_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.KNOWLEDGE_MANAGE, "knowledge_docs")
    return ok(ctx, _full(_get(ctx, doc_id)))


@router.delete("/knowledge-docs/{doc_id}", status_code=204, response_class=Response)
def delete_knowledge_doc(doc_id: str, ctx: RequestContext = Depends(current)):
    ctx.require(Permission.KNOWLEDGE_MANAGE, "knowledge_docs")
    row = _get(ctx, doc_id)
    if row.tenant_id == GLOBAL:
        ctx.deferred_audits.append(dict(action="knowledge_doc.delete", resource=f"knowledge_doc:{row.id}", result="denied", details={"reason": "shared_document"}))
        raise ApiError("PERMISSION_DENIED", "shared documents cannot be changed from a tenant", status=403)
    ctx.db.delete(row)
    ctx.db.flush()
    ctx.audit("knowledge_doc.delete", f"knowledge_doc:{doc_id}", {"kind": row.kind, "title": row.title[:120], "text_sha256": row.text_sha256})
    return Response(status_code=204)
