"""Response envelopes (api.md). ``Envelope[T]`` gives the OpenAPI schema typed ``data``."""

from __future__ import annotations

from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict

T = TypeVar("T")


class Meta(BaseModel):
    request_id: str
    next_cursor: str | None = None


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


def wrap(data: Any, request_id: str, next_cursor: str | None = None) -> dict[str, Any]:
    return {"data": data, "meta": {"request_id": request_id, "next_cursor": next_cursor}}
