"""Repository scans: submit a public repository URL (fetched as an archive of its HEAD commit) or upload an archive; the scan runs as a background job and never executes anything from the repository.

POST /v1/scans/repositories  analyst and up (``scans:run``; a scan is a write that makes outbound fetches, so the read-only auditor and the customer viewer cannot start one): JSON ``{"url": "https://github.com/owner/repo"}`` or a multipart upload with the field ``archive`` (.zip / .tar / .tar.gz, size-capped).
GET  /v1/scans, GET /v1/scans/{id}  (``protection:read``): the job and, once completed, its findings by file and severity.
"""

from __future__ import annotations

from datetime import datetime
from email import policy
from email.message import Message
from email.parser import BytesParser
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select

from triagepilot.authz import Permission
from triagepilot.telemetry import new_id, utcnow
from triagepilot_api.auth.request_context import RequestContext, UnitOfWorkRoute, current
from triagepilot_api.core.config import get_settings
from triagepilot_api.core.envelope import Envelope
from triagepilot_api.core.errors import ApiError, not_found
from triagepilot_api.db.detector_models import ScanRow
from triagepilot_api.routes.helpers import (
    Cursor,
    decode_cursor,
    encode_cursor,
    idem_lookup,
    idem_store,
    idempotency_key,
    ok,
    request_hash,
)
from triagepilot_api.scans import fetch, runner

router = APIRouter(route_class=UnitOfWorkRoute, tags=["scans"])
MAX_ACTIVE = 5  # queued + running scans per tenant
Severity = Literal["informational", "low", "medium", "high", "critical"]


class ScanRequest(BaseModel):
    """The JSON form of the request (the other form is the multipart upload). Unknown fields are refused."""

    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=300, description="https URL of a public repository on an allowed host")


def _validation_error(exc: ValidationError) -> ApiError:
    """The same shape FastAPI's own body validation answers: where and why, never the submitted value."""
    return ApiError("VALIDATION_ERROR", "Request validation failed", [{"loc": ["body", *[str(p) for p in e.get("loc", [])]], "msg": str(e.get("msg", ""))} for e in exc.errors()])


class ScanSource(BaseModel):
    kind: Literal["git", "archive"]
    value: str
    commit: str | None = None


class ScanPackage(BaseModel):
    ecosystem: str
    name: str
    version: str | None = None
    advisory_id: str


class ScanFinding(BaseModel):
    rule_id: str
    kind: str  # malicious_package | install_hook | obfuscation | build_hook | auto_run_task (and manifest | repository: informational notes of the scanner)
    severity: Severity
    file: str
    line: int | None = None
    snippet: str
    explanation: str
    package: ScanPackage | None = None


class Scan(BaseModel):
    id: str
    source: ScanSource
    status: Literal["queued", "fetching", "scanning", "completed", "failed"]
    error: str | None = None
    files_scanned: int
    summary: dict[str, int]
    malicious_packages_db_version: str | None = None
    created_by: str
    created_at: datetime
    completed_at: datetime | None = None
    findings: list[ScanFinding] | None = None  # only on GET /v1/scans/{id} of a completed scan


class ScanPage(BaseModel):
    items: list[Scan]
    next_cursor: str | None = None


def _out(r: ScanRow, *, with_findings: bool = False) -> Scan:
    return Scan(id=r.id, source=r.source, status=r.status, error=r.error, files_scanned=r.files_scanned, summary=dict(r.summary or {}),  # type: ignore[arg-type]
                malicious_packages_db_version=r.malicious_packages_db_version, created_by=r.created_by, created_at=r.created_at, completed_at=r.completed_at,
                findings=[ScanFinding(**f) for f in r.findings or []] if with_findings and r.status == "completed" else None)


async def _raw_body(request: Request) -> bytes:
    return await request.body()


MAX_PARTS = 6  # the form has one field (`archive`); the stdlib parser costs about a millisecond and 40 times the body in memory PER PART, so the number of parts is bounded before it runs


def _multipart_archive(content_type: str, body: bytes) -> tuple[str, bytes]:
    """The ``archive`` field of a multipart/form-data body (stdlib parser: no extra dependency). Returns (file name, bytes)."""
    probe = Message()
    probe["Content-Type"] = content_type
    boundary = probe.get_boundary()
    if not boundary or len(boundary) > 200:
        raise ApiError("VALIDATION_ERROR", "the upload is not valid multipart/form-data")
    if body.count(b"--" + boundary.encode("latin-1", "replace")) > MAX_PARTS + 1:  # the parts and the closing delimiter
        raise ApiError("VALIDATION_ERROR", f"the upload has too many parts: send the archive as the one form field `archive` (at most {MAX_PARTS} parts are read)")
    msg = BytesParser(policy=policy.HTTP).parsebytes(b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    if not msg.is_multipart():
        raise ApiError("VALIDATION_ERROR", "the upload is not valid multipart/form-data")
    for part in msg.iter_parts():
        if part.get_param("name", header="content-disposition") == "archive":
            data = part.get_payload(decode=True) or b""
            name = (part.get_filename() or "archive").replace("\\", "/").rsplit("/", 1)[-1][:120] or "archive"
            return name, bytes(data)
    raise ApiError("VALIDATION_ERROR", "the multipart upload has no 'archive' field")


@router.post("/scans/repositories", response_model=Envelope[Scan], status_code=202, openapi_extra={"requestBody": {"required": True, "content": {
    "application/json": {"schema": {"type": "object", "required": ["url"], "additionalProperties": False, "properties": {"url": {"type": "string", "maxLength": 300, "description": "https URL of a public repository on an allowed host"}}}},
    "multipart/form-data": {"schema": {"type": "object", "required": ["archive"], "properties": {"archive": {"type": "string", "format": "binary", "description": ".zip, .tar, .tar.gz or .tgz"}}}}}}})
def create_scan(request: Request, ctx: RequestContext = Depends(current), raw: bytes = Depends(_raw_body)):
    """Start a repository scan. JSON body ``{"url": "https://github.com/owner/repo"}`` (an https URL of a public repository on an allowed host: the archive of its HEAD commit is fetched, never a clone) or
    a multipart upload with the field ``archive``. Answers 202 with the scan; poll GET /v1/scans/{id}. At most 5 scans per tenant run at once (429)."""
    ctx.require(Permission.SCANS_RUN, "scans")
    key = idempotency_key(request)
    assert key is not None
    s = get_settings()
    ctype = request.headers.get("content-type", "")
    upload: bytes | None = None
    if ctype.lower().startswith("multipart/form-data"):
        name, upload = _multipart_archive(ctype, raw)
        if not upload:
            raise ApiError("VALIDATION_ERROR", "the uploaded archive is empty")
        if len(upload) > s.scan_archive_max_mb * 1024 * 1024:
            raise ApiError("PAYLOAD_TOO_LARGE", f"the archive is larger than {s.scan_archive_max_mb} MB")
        if not name.lower().endswith((".zip", ".tar", ".tar.gz", ".tgz")):
            raise ApiError("VALIDATION_ERROR", "the archive must be a .zip, .tar, .tar.gz or .tgz file")
        source = {"kind": "archive", "value": name, "commit": None}
        h = request_hash({"archive": name, "sha256": __import__("hashlib").sha256(upload).hexdigest()})
    else:
        try:
            body = ScanRequest.model_validate_json(raw or b"{}")
        except ValidationError as exc:
            raise _validation_error(exc) from None
        try:
            ref = fetch.parse_repo_url(body.url)
        except fetch.FetchError as exc:
            raise ApiError("VALIDATION_ERROR", exc.message, [{"loc": ["body", "url"], "msg": exc.message}]) from None
        source = {"kind": "git", "value": ref.canonical, "commit": None}
        h = request_hash(source)
    cached = idem_lookup(ctx, "scan.create", key, h)
    if cached is not None:
        return cached
    runner.fail_stale(ctx.db, ctx.tenant_id, utcnow())
    active = ctx.db.execute(select(func.count()).select_from(ScanRow).where(ScanRow.tenant_id == ctx.tenant_id, ScanRow.status.in_(("queued", "fetching", "scanning")))).scalar_one()
    if active >= MAX_ACTIVE:
        raise ApiError("RATE_LIMITED", f"{MAX_ACTIVE} scans are already running for this tenant; wait for one to finish", status=429)
    row = ScanRow(id=new_id("scan"), tenant_id=ctx.tenant_id, source=source, status="queued", files_scanned=0, summary={}, findings=[], created_by=ctx.user_id, created_at=utcnow())
    ctx.db.add(row)
    ctx.db.flush()
    ctx.audit("scan.create", f"scan:{row.id}", {"source_kind": source["kind"], "source": source["value"], "bytes": len(upload) if upload is not None else None})
    out = _out(row)
    idem_store(ctx, "scan.create", key, h, 202, out.model_dump(mode="json"))
    scan_id, tenant_id = row.id, ctx.tenant_id
    ctx.after_commit.append(lambda: runner.submit(tenant_id, scan_id, upload))  # only once the row is durable
    return ok(ctx, out)


@router.get("/scans", response_model=Envelope[ScanPage])
def list_scans(ctx: RequestContext = Depends(current), limit: int = Query(50, ge=1, le=200), cursor: Cursor = None):
    """The tenant's repository scans, newest first, without their findings (open one scan for those). A scan that has been running past its limit is marked failed when listed."""
    ctx.require(Permission.PROTECTION_READ, "scans")
    runner.fail_stale(ctx.db, ctx.tenant_id, utcnow())
    off = decode_cursor(cursor)
    rows = ctx.db.execute(select(ScanRow).where(ScanRow.tenant_id == ctx.tenant_id).order_by(ScanRow.created_at.desc(), ScanRow.id.desc()).offset(off).limit(limit + 1)).scalars().all()
    return ok(ctx, ScanPage(items=[_out(r) for r in rows[:limit]], next_cursor=encode_cursor(off + limit) if len(rows) > limit else None))


@router.get("/scans/{scan_id}", response_model=Envelope[Scan])
def get_scan(scan_id: str, ctx: RequestContext = Depends(current)):
    """One repository scan with its findings (the stored findings are capped; when the cap was reached the scan says so with a final finding SC-REPO-100)."""
    ctx.require(Permission.PROTECTION_READ, f"scan:{scan_id}")
    row = ctx.db.execute(select(ScanRow).where(ScanRow.tenant_id == ctx.tenant_id, ScanRow.id == scan_id)).scalar_one_or_none()
    if row is None:
        raise not_found("scan")
    runner.fail_stale(ctx.db, ctx.tenant_id, utcnow())
    return ok(ctx, _out(row, with_findings=True))
