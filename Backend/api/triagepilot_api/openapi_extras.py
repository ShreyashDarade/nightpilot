"""Facts about the API that the handlers enforce but FastAPI cannot see, added to the OpenAPI document.

Idempotency-Key: the handlers read the header themselves (routes/common.idempotency_key), so FastAPI does not know it exists. Every operation whose handler calls
``idempotency_key(request)`` without ``required=False`` gets the header declared as a required parameter. tests/contract/test_api_openapi_truth.py proves the declaration
against behaviour (the operation really answers 422 without the header, and does not when it is sent), so the source scan below cannot drift.
"""

from __future__ import annotations

import inspect
import re
from typing import Any

from fastapi import FastAPI
from fastapi.routing import APIRoute

IDEMPOTENCY_PARAMETER: dict[str, Any] = {
    "name": "Idempotency-Key", "in": "header", "required": True,
    "description": "Client-chosen key (1-128 printable characters). Repeating a request with the same key and body returns the stored answer (header Idempotent-Replay: true); the same key with a different body is 409.",
    "schema": {"type": "string", "minLength": 1, "maxLength": 128},
}
_REQUIRED_CALL = re.compile(r"idempotency_key\(\s*request\s*\)")


def _source(fn: Any) -> str:
    try:
        return inspect.getsource(fn)
    except (OSError, TypeError):
        return ""


def requires_idempotency_key(route: APIRoute) -> bool:
    """The handler, or a helper of its own module it calls (one level: ``_toggle``), asks for the key."""
    source = _source(route.endpoint)
    if _REQUIRED_CALL.search(source):
        return True
    module_globals = getattr(route.endpoint, "__globals__", {})
    for name in set(re.findall(r"\b(_\w+)\(", source)):
        helper = module_globals.get(name)
        if inspect.isfunction(helper) and helper.__module__ == route.endpoint.__module__ and _REQUIRED_CALL.search(_source(helper)):
            return True
    return False


def _api_routes(app: FastAPI):
    """(APIRoute, path as published in the OpenAPI) for every route, including those of included routers (FastAPI nests them lazily; ``iter_route_contexts`` is what its own
    OpenAPI builder uses). Older FastAPI versions keep a flat ``app.routes``."""
    from fastapi import routing

    if hasattr(routing, "iter_route_contexts"):
        for ctx in routing.iter_route_contexts(app.routes):
            if isinstance(ctx.original_route, APIRoute):
                yield ctx.original_route, ctx.path_format
        return
    for route in app.routes:  # pragma: no cover - older FastAPI
        if isinstance(route, APIRoute):
            yield route, route.path_format


def declare_idempotency_header(app: FastAPI, schema: dict[str, Any]) -> None:
    for route, path in _api_routes(app):
        if not route.include_in_schema or not requires_idempotency_key(route):
            continue
        for method in route.methods or ():
            op = schema.get("paths", {}).get(path, {}).get(method.lower())
            if op is None:
                continue
            params = op.setdefault("parameters", [])
            if not any(p.get("in") == "header" and p.get("name", "").lower() == "idempotency-key" for p in params):
                params.append(dict(IDEMPOTENCY_PARAMETER))


def install(app: FastAPI) -> None:
    """Wrap ``app.openapi`` so the document is built once, with the extras. Call after every router is included."""
    original = app.openapi

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            schema = original()
            declare_idempotency_header(app, schema)
            app.openapi_schema = schema
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]
