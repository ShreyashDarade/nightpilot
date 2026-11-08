"""Error envelope. Never leaks secrets, stack traces, raw payloads or other-tenant existence."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from sqlalchemy import exc as sa_exc
from starlette.exceptions import HTTPException as StarletteHTTPException

from triagepilot.enrichment import DatasetUnavailable

log = logging.getLogger("triagepilot.api")

STATUS_BY_CODE = {
    "AUTHENTICATION_REQUIRED": 401,
    "PERMISSION_DENIED": 403,
    "LOCAL_LOGIN_DISABLED": 403,  # password login is off in prod (OIDC only) unless break-glass is enabled
    "REAUTH_REQUIRED": 403,  # fresh password re-entry needed; never a reason to sign the user out
    "PRECONDITION_REQUIRED": 428,
    "NOT_FOUND": 404,
    "TENANT_SCOPE_INVALID": 403,
    "VALIDATION_ERROR": 422,
    "SCHEMA_VALIDATION_FAILED": 422,
    "RATE_LIMITED": 429,
    "CONNECTOR_UNAVAILABLE": 503,
    "INTEL_UNAVAILABLE": 503,  # a threat-intel dataset (CISA KEV, ATT&CK) is missing or fails its checksum: no stub data is served in its place
    "HUNT_TOO_BROAD": 422,  # a valid hunt that could not finish within its scan budget (10 s): narrow the window or add an event type / source filter; not an overload, so not a 503
    "SERVICE_BUSY": 503,  # database pool exhausted, lock wait or statement timeout: retry shortly
    "RENDERER_UNAVAILABLE": 503,  # no usable PDF renderer (the WeasyPrint service is unreachable and there is no local Chromium): other export formats still work
    "ACTION_APPROVAL_REQUIRED": 409,
    "MODEL_PROVIDER_UNAVAILABLE": 503,
    "RESOURCE_EXPIRED": 410,
    "CONFLICT": 409,
    "PAYLOAD_TOO_LARGE": 413,
    "KILL_SWITCH_ENGAGED": 423,
    "INTERNAL_ERROR": 500,
}


class ApiError(Exception):
    def __init__(self, code: str, message: str, details: list[Any] | None = None, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or []
        self.status = status or STATUS_BY_CODE.get(code, 400)
        self.headers: dict[str, str] = {}  # extra response headers (Retry-After on 429)


def not_found(what: str = "resource") -> ApiError:
    """Used for missing AND other-tenant records so existence is never revealed."""
    return ApiError("NOT_FOUND", f"{what} not found")


def request_id_of(request: Request) -> str:
    return getattr(request.state, "request_id", "req_unknown")


def error_response(request: Request, err: ApiError, headers: dict[str, str] | None = None) -> JSONResponse:
    rid = request_id_of(request)
    hdrs = {"X-Request-ID": rid, **(headers or {})}
    return JSONResponse(
        status_code=err.status,
        content={"error": {"code": err.code, "message": err.message, "details": err.details}, "meta": {"request_id": rid}},
        headers=hdrs,
    )


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        return error_response(request, exc, exc.headers or None)

    @app.exception_handler(sa_exc.TimeoutError)
    async def _pool_busy(request: Request, exc: sa_exc.TimeoutError) -> JSONResponse:  # connection pool exhausted
        log.warning("database pool exhausted")
        err = ApiError("SERVICE_BUSY", "The service is busy; retry shortly")
        err.headers["Retry-After"] = "2"
        return error_response(request, err, err.headers)

    @app.exception_handler(sa_exc.OperationalError)
    async def _db_busy(request: Request, exc: sa_exc.OperationalError) -> JSONResponse:
        text = str(getattr(exc, "orig", exc)).lower()
        if "lock timeout" in text or "statement timeout" in text or "canceling statement" in text or "idle-in-transaction" in text or "database is locked" in text:
            log.warning("database busy: %s", "lock/statement timeout")
            err = ApiError("SERVICE_BUSY", "The service is busy; retry shortly")
            err.headers["Retry-After"] = "2"
            return error_response(request, err, err.headers)
        raise exc

    @app.exception_handler(DatasetUnavailable)
    async def _intel_unavailable(request: Request, exc: DatasetUnavailable) -> JSONResponse:
        log.error("threat-intel dataset unavailable request_id=%s: %s", request_id_of(request), exc)  # the reason names files: it goes to the log, never to the caller
        return error_response(request, ApiError("INTEL_UNAVAILABLE", "The threat-intel data set is unavailable; no substitute data is served"))

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Only location + message: never echo submitted values (could hold secrets/raw payloads).
        details = [{"loc": [str(p) for p in e.get("loc", [])], "msg": str(e.get("msg", ""))} for e in exc.errors()]
        return error_response(request, ApiError("VALIDATION_ERROR", "Request validation failed", details))

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == 404:
            return error_response(request, not_found("route"))
        if exc.status_code == 405:  # RFC 9110 15.5.6: a 405 names ALL the methods the resource allows (the union over every route at that path)
            from triagepilot_api.core.openapi_extras import allowed_methods

            union = allowed_methods(request.app, request.url.path)
            if not union:  # no route knows the path: fall back to what the router itself said
                allow = dict(exc.headers or {}).get("Allow") or dict(exc.headers or {}).get("allow")
                union = [m.strip() for m in allow.split(",")] if allow else []
            header = {"Allow": ", ".join(union)} if union else None
            if request.method == "OPTIONS" and union:  # RFC 9110 9.3.7: say what the resource supports; nothing else is revealed
                return Response(status_code=204, headers=header)
            return error_response(request, ApiError("VALIDATION_ERROR", "method not allowed", status=405), header)
        code = {401: "AUTHENTICATION_REQUIRED", 403: "PERMISSION_DENIED"}.get(exc.status_code, "VALIDATION_ERROR")
        return error_response(request, ApiError(code, "request rejected", status=exc.status_code))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled error request_id=%s type=%s", request_id_of(request), type(exc).__name__, exc_info=True)
        return error_response(request, ApiError("INTERNAL_ERROR", "Internal error", status=500))
