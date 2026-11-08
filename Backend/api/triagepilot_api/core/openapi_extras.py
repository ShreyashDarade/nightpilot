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


def _template_regex(path_format: str) -> re.Pattern[str]:
    parts = re.split(r"(\{[^}]+\})", path_format)
    return re.compile("^" + "".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts) + "$")


_METHODS_BY_TEMPLATE: dict[int, list[tuple[re.Pattern[str], frozenset[str]]]] = {}


def allowed_methods(app: FastAPI, path: str) -> list[str]:
    """Every method any route of the application serves at this concrete path (the union over ALL routes that match it, not just the first one the router tried), plus OPTIONS.
    Empty when no route matches. HEAD is listed because Starlette answers it for every GET route."""
    table = _METHODS_BY_TEMPLATE.get(id(app))
    if table is None:
        by_template: dict[str, set[str]] = {}
        for route, template in _api_routes(app):
            by_template.setdefault(template, set()).update(route.methods or ())
        table = [(_template_regex(t), frozenset(m)) for t, m in by_template.items()]
        _METHODS_BY_TEMPLATE[id(app)] = table
    matching = [(rx, methods) for rx, methods in table if rx.match(path)]
    if not matching:
        return []
    # /v1/hunts/run also fits /v1/hunts/{hunt_id}: the document lists the methods of the template that names the path, so the MOST LITERAL matching templates decide (fewest parameters)
    fewest = min(rx.pattern.count("[^/]+") for rx, _ in matching)
    found: set[str] = set()
    for rx, methods in matching:
        if rx.pattern.count("[^/]+") == fewest:
            found |= methods
    return sorted(found | {"OPTIONS"})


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


SCIM_MEDIA = "application/scim+json"
_SCIM_ERROR: dict[str, Any] = {
    "title": "ScimError", "type": "object", "required": ["schemas", "status", "detail"],
    "properties": {"schemas": {"type": "array", "items": {"type": "string"}}, "status": {"type": "string"}, "detail": {"type": "string"}, "scimType": {"type": ["string", "null"]}},
}


def declare_scim_media_type(schema: dict[str, Any]) -> None:
    """SCIM (RFC 7644 3.1) answers ``application/scim+json`` on every status, errors included; FastAPI documents ``application/json``. Rename the documented response media type of every
    /scim/ operation (the schemas stay as they are). A SCIM request body is accepted as either media type, so both are documented for requests."""
    for path, item in schema.get("paths", {}).items():
        if not path.startswith("/scim/"):
            continue
        for op in item.values():
            if not isinstance(op, dict):
                continue
            for status, resp in op.get("responses", {}).items():
                content = resp.get("content")
                if content and "application/json" in content:
                    resp["content"] = {SCIM_MEDIA if k == "application/json" else k: v for k, v in content.items()}
                    if str(status).startswith(("4", "5")):  # errors: SCIM's own body {schemas, status, detail, scimType}, not the console's envelope
                        resp["content"] = {SCIM_MEDIA: {"schema": {"$ref": "#/components/schemas/ScimError"}}}
                        schema.setdefault("components", {}).setdefault("schemas", {})["ScimError"] = _SCIM_ERROR
            body = op.get("requestBody", {}).get("content")
            if body and "application/json" in body and SCIM_MEDIA not in body:
                body[SCIM_MEDIA] = body["application/json"]


# ---------------------------------------------------------------------------------------------------- the input guard, stated in the document
# core/input_guard.py refuses control characters (and lone surrogates) in the path, the query string and every string of a JSON body. FastAPI cannot see that, so the document would call
# a string with a control character valid and a conforming client (or a generator such as schemathesis) would be refused with a 422 it was never told about. These patterns state the rule.
# (A lone surrogate cannot be written in a JSON Schema pattern; JSON itself cannot carry one without an escape.)
TEXT_PATTERN = "^[^\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f]*$"  # text: tab, line feed and carriage return are allowed
QUERY_PATTERN = "^[^\\u0000-\\u0008\\u000a-\\u001f]*$"  # a query value: tab only
PATH_PATTERN = "^[^\\u0000-\\u001f]*$"  # a path segment: none
SAFE_JSON = "TextSafeJson"
_SAFE_REF = f"#/components/schemas/{SAFE_JSON}"
_NO_PATTERN_FORMATS = {"date-time", "date", "email", "uri", "uuid", "password", "binary", "byte", "time", "duration", "ipv4", "ipv6", "hostname"}


def _safe_json_schema() -> dict[str, Any]:
    return {
        "title": "TextSafeJson",
        "description": "Any JSON value whose strings and object keys carry no control character other than tab, line feed and carriage return (what the input guard enforces).",
        "anyOf": [
            {"type": "string", "pattern": TEXT_PATTERN}, {"type": "number"}, {"type": "boolean"}, {"type": "null"},
            {"type": "array", "items": {"$ref": _SAFE_REF}},
            {"type": "object", "additionalProperties": {"$ref": _SAFE_REF}, "propertyNames": {"pattern": TEXT_PATTERN}},
        ],
    }


def _guard_node(node: Any) -> None:  # noqa: ANN401
    """Add the text pattern to every string of a (request) schema node, and make free-form values refer to TextSafeJson. Mutates in place; a ``$ref`` is left alone (its target is visited itself)."""
    if not isinstance(node, dict) or "$ref" in node:
        return
    for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
        for sub in node.get(key, []) or []:
            _guard_node(sub)
    kind = node.get("type")
    if kind == "string":
        if "enum" not in node and "const" not in node and "pattern" not in node and node.get("format") not in _NO_PATTERN_FORMATS:
            node["pattern"] = TEXT_PATTERN
    elif kind == "array":
        _guard_node(node.get("items"))
    elif kind == "object" or "properties" in node:
        for prop in (node.get("properties") or {}).values():
            _guard_node(prop)
        extra = node.get("additionalProperties")
        if extra is True or extra == {}:
            node["additionalProperties"] = {"$ref": _SAFE_REF}
        elif isinstance(extra, dict):
            _guard_node(extra)
        if "propertyNames" not in node and (extra is not False):
            node["propertyNames"] = {"pattern": TEXT_PATTERN}
    elif kind is None and not any(k in node for k in ("anyOf", "oneOf", "allOf", "enum", "const", "items", "properties")):
        node["$ref"] = _SAFE_REF  # a field typed Any: the value is any JSON, text-safe


def _refs(node: Any, out: set[str]) -> None:  # noqa: ANN401
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
            out.add(ref.rsplit("/", 1)[1])
        for v in node.values():
            _refs(v, out)
    elif isinstance(node, list):
        for v in node:
            _refs(v, out)


def declare_input_guard(schema: dict[str, Any]) -> None:
    """State, in the document, what InputGuardMiddleware enforces: a pattern on every string path / query parameter and on every string a request body can carry."""
    components = schema.setdefault("components", {}).setdefault("schemas", {})
    reach: set[str] = set()
    for item in schema.get("paths", {}).values():
        for op in item.values():
            if not isinstance(op, dict):
                continue
            for param in [*item.get("parameters", []), *op.get("parameters", [])]:
                if param.get("in") in ("path", "query") and isinstance(param.get("schema"), dict):
                    holder = param["schema"]
                    pattern = PATH_PATTERN if param["in"] == "path" else QUERY_PATTERN
                    for sub in [holder, *holder.get("anyOf", [])]:
                        if sub.get("type") == "string" and "enum" not in sub and "pattern" not in sub and sub.get("format") not in _NO_PATTERN_FORMATS:
                            sub["pattern"] = pattern
            for media in op.get("requestBody", {}).get("content", {}).values():
                _refs(media.get("schema"), reach)
                _guard_node(media.get("schema"))
    seen: set[str] = set()
    todo = sorted(reach)
    while todo:  # every component a body can reach, transitively
        name = todo.pop()
        if name in seen or name not in components:
            continue
        seen.add(name)
        _guard_node(components[name])
        more: set[str] = set()
        _refs(components[name], more)
        todo.extend(sorted(more - seen))
    if any(_SAFE_REF in str(components[n]) for n in seen) or any(_SAFE_REF in str(op) for item in schema.get("paths", {}).values() for op in item.values()):
        components[SAFE_JSON] = _safe_json_schema()


def declare_permissions(app: FastAPI, schema: dict[str, Any]) -> None:
    """State, in every operation's description, the ONE permission its handler requires and which roles hold it. Both come from the code that enforces them: the permission is read from the
    handler's ``ctx.require(Permission.X, ...)`` (the same reading that makes a forbidden caller get 403 before 422, ``route_permission``) and the roles from the RBAC table the runtime uses, so
    the text cannot drift from behaviour. An operation that requires several permissions or decides conditionally keeps the description its author wrote."""
    from triagepilot.authz import PERMISSIONS_BY_ROLE
    from triagepilot_api.auth.request_context import route_permission

    for route, path in _api_routes(app):
        if not route.include_in_schema:
            continue
        perm = route_permission(route)
        if perm is None:
            continue
        roles = sorted(role for role, held in PERMISSIONS_BY_ROLE.items() if perm in held)
        note = f"**Permission:** `{perm.value}`. Roles that hold it: {', '.join(roles)}."
        for method in route.methods or ():
            op = schema.get("paths", {}).get(path, {}).get(method.lower())
            if op is not None and note not in (op.get("description") or ""):
                op["description"] = ((op.get("description") or "").rstrip() + chr(10) * 2 + note).strip()


def declare_response_examples(schema: dict[str, Any]) -> None:
    """Add the response examples stored in ``openapi_response_examples.json``: real answers of this API on the demo tenant, captured and shortened by scripts/gen_openapi_examples.py (nothing is
    written by hand). tests/contract/test_api_openapi_examples.py proves every one still validates against the response model of its route."""
    import json
    from pathlib import Path

    path = Path(__file__).with_name("openapi_response_examples.json")
    if not path.is_file():
        return
    for key, item in json.loads(path.read_text(encoding="utf-8")).items():
        method, template = key.split(" ", 1)
        op = schema.get("paths", {}).get(template, {}).get(method.lower())
        media = (op or {}).get("responses", {}).get(str(item["status"]), {}).get("content", {}).get("application/json")
        if media is not None:
            media.setdefault("example", item["example"])


def install(app: FastAPI) -> None:
    """Wrap ``app.openapi`` so the document is built once, with the extras. Call after every router is included."""
    original = app.openapi

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            schema = original()
            declare_idempotency_header(app, schema)
            declare_permissions(app, schema)
            declare_response_examples(schema)
            declare_scim_media_type(schema)
            declare_input_guard(schema)
            app.openapi_schema = schema
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]
