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
