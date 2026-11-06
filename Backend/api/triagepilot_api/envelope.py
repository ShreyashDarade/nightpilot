"""Response envelopes (api.md). ``Envelope[T]`` gives the OpenAPI schema typed ``data``."""

from __future__ import annotations

from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, model_serializer

T = TypeVar("T")


class Meta(BaseModel):
    request_id: str
    next_cursor: str | None = None
    warnings: list[str] = []  # non-fatal notes for the caller; omitted from the JSON when empty
    recommended: dict[str, Any] | None = None  # UI prefill hints (AI settings); omitted when absent

    @model_serializer(mode="wrap")
    def _omit_empty(self, handler):  # noqa: ANN001, ANN202
        out = handler(self)
        if not out.get("warnings"):
            out.pop("warnings", None)
        if out.get("recommended") is None:
            out.pop("recommended", None)
        return out


class Envelope(BaseModel, Generic[T]):
    model_config = ConfigDict(from_attributes=True)
    data: T
    meta: Meta


class AcceptedJob(BaseModel):
    run_id: str
    status_url: str
    status: str
    budget: dict[str, Any] = {}
    template: str = "default_triage"


class ErrorBody(BaseModel):
    code: str
    message: str
    details: list[Any] = []


class ErrorEnvelope(BaseModel):
    error: ErrorBody
    meta: Meta


def wrap(data: Any, request_id: str, next_cursor: str | None = None, *, warnings: list[str] | None = None,
         recommended: dict[str, Any] | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"request_id": request_id, "next_cursor": next_cursor}
    if warnings:
        meta["warnings"] = warnings
    if recommended is not None:
        meta["recommended"] = recommended
    return {"data": data, "meta": meta}


class ErrorBody(BaseModel):
    code: str
    message: str
    details: list[Any] = []


class ErrorEnvelope(BaseModel):
    """What every non-2xx answer looks like (errors.py): ``{"error": {code, message, details}, "meta": {request_id}}``."""

    error: ErrorBody
    meta: Meta


# Declared on every operation (FastAPI(responses=...)): the statuses the API really answers with, all in the one error envelope.
ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorEnvelope, "description": "Malformed request: a query parameter given more than once, or too many parameters"},
    401: {"model": ErrorEnvelope, "description": "Authentication required, or the credential or signature was rejected"},
    403: {"model": ErrorEnvelope, "description": "Permission denied, or fresh re-authentication required (code REAUTH_REQUIRED)"},
    404: {"model": ErrorEnvelope, "description": "Not found (also another tenant's object: existence is never revealed)"},
    409: {"model": ErrorEnvelope, "description": "Conflict with the current state, or an Idempotency-Key reused with a different request"},
    410: {"model": ErrorEnvelope, "description": "The resource has expired"},
    413: {"model": ErrorEnvelope, "description": "Request body too large"},
    422: {"model": ErrorEnvelope, "description": "Validation error: details carry the location and message of each problem, never the submitted values"},
    423: {"model": ErrorEnvelope, "description": "A kill switch is engaged"},
    428: {"model": ErrorEnvelope, "description": "A precondition header (If-Match) is required"},
    429: {"model": ErrorEnvelope, "description": "Rate limited; Retry-After says when to retry"},
    503: {"model": ErrorEnvelope, "description": "Service busy or a dependency is unavailable; Retry-After says when to retry"},
}
