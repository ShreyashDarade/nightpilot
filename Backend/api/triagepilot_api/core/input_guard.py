"""Finding Q-9: control characters in input never reach the database.

A NUL (U+0000) in a string is legal JSON (``"a\\u0000b"``) and legal in a percent-encoded query (``?q=a%00b``), but PostgreSQL text cannot hold it: the driver raises, and the
caller got a 500 for what is plainly bad input. The same holds for lone UTF-16 surrogates (``"\\ud800"``), which Python accepts and a UTF-8 database cannot store. The fix is
one gate in front of every route, not a check per field:

* query string and path: any C0 control character (U+0000-U+001F) except TAB in a query value is refused, 422 ``VALIDATION_ERROR`` naming the parameter, never the value;
* JSON request bodies: the same C0 set, except TAB, LF and CR (descriptions, notes and the YAML of a detection rule are multi-line text), plus lone surrogates.

DEL (U+007F) and the C1 range are left alone: the database stores them and no part of the API treats them as syntax.
The check works on the bytes of the body, so it costs a regular-expression scan, and it runs inside ``BodyLimitMiddleware`` so the body it buffers is already size-bounded.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl

from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_QUERY_FIELDS = 100  # same bound as QueryGuardMiddleware.MAX_QUERY_PARAMS
MESSAGE ="control characters (U+0000-U+001F other than tab, line feed and carriage return in text fields) and lone surrogates are not allowed"
MAX_LOCATIONS = 5

_C0_QUERY = re.compile("[\x00-\x08\x0a-\x1f]")  # tab allowed in a query value
_C0_PATH = re.compile("[\x00-\x1f]")
# A JSON escape of a C0 character that is not TAB (09), LF (0a) or CR (0d). The leading `(?<!\\)(?:\\\\)*` makes the match start at a real escape: an even run of
# backslashes is escaped backslashes (the text `\\u0000`, six literal characters), an odd run ends in a real `\u` escape.
_C0_ESCAPE = re.compile(rb"(?<!\\)(?:\\\\)*\\u00(?:0[0-8bcefBCEF]|1[0-9a-fA-F])")
_SURROGATE_ESCAPE = re.compile(rb"\\u[dD][89a-fA-F][0-9a-fA-F]{2}")
_BAD_TEXT = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]")
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _has_bad_text(s: str) -> bool:
    return _BAD_TEXT.search(s) is not None


def bad_locations(doc: Any, *, limit: int = MAX_LOCATIONS) -> list[list[str]]:
    """Field paths (keys and list positions, never values) of strings or keys holding a forbidden character. Iterative: a deeply nested body cannot exhaust the stack here."""
    found: list[list[str]] = []
    stack: list[tuple[list[str], Any]] = [([], doc)]
    while stack and len(found) < limit:
        path, node = stack.pop()
        if isinstance(node, str):
            if _has_bad_text(node):
                found.append(path)
        elif isinstance(node, dict):
            for k, v in node.items():
                if isinstance(k, str) and _has_bad_text(k):
                    found.append([*path, "<key>"])
                stack.append(([*path, str(k)[:64] if not _has_bad_text(str(k)) else "<key>"], v))
        elif isinstance(node, list):
            stack.extend(([*path, str(i)], v) for i, v in enumerate(node))
    return found


def body_problem(raw: bytes) -> list[dict[str, Any]] | None:
    """None when a JSON body is clean, else the 422 ``details``. Bytes first (cheap), the parsed document only on a hit, to say WHERE."""
    escaped = _C0_ESCAPE.search(raw) is not None
    surrogate = _SURROGATE_ESCAPE.search(raw) is not None
    if not (escaped or surrogate):
        return None
    try:
        locs = bad_locations(json.loads(raw))
    except (ValueError, RecursionError):
        locs = []
    if surrogate and not escaped and not locs:
        return None  # a valid surrogate PAIR (an emoji written as two escapes) parses to one character: nothing forbidden
    return [{"loc": ["body", *p], "msg": MESSAGE} for p in locs] or [{"loc": ["body"], "msg": MESSAGE}]


def query_problem(query_string: bytes) -> list[dict[str, Any]] | None:
    if not query_string:
        return None
    text = query_string.decode("latin-1")
    if "%" not in text and not _C0_QUERY.search(text):
        return None
    bad: list[str] = []
    try:
        pairs = parse_qsl(text, keep_blank_values=True, max_num_fields=MAX_QUERY_FIELDS)
    except ValueError:
        return None  # too many parameters is QueryGuardMiddleware's answer, not this one's
    for key, value in pairs:
        if _C0_QUERY.search(key):
            bad.append("<name>")
        elif _C0_QUERY.search(value):
            bad.append(key[:64])
    if not bad:
        return None
    return [{"loc": ["query", k], "msg": MESSAGE} for k in dict.fromkeys(bad)][:MAX_LOCATIONS]


def path_problem(path: str) -> list[dict[str, Any]] | None:
    """``scope["path"]`` is already percent-decoded by the server, so ``/v1/alerts/a%00b`` arrives holding a real NUL; decoding it again would refuse the literal text ``%00``."""
    return [{"loc": ["path"], "msg": MESSAGE}] if _C0_PATH.search(path) else None


def _is_json(scope: Scope) -> bool:
    for k, v in scope.get("headers", []):
        if k == b"content-type":
            media = v.split(b";", 1)[0].strip().lower()
            return media == b"application/json" or media.endswith(b"+json")
    return False


_AUTH_TABLES: dict[int, list[tuple[Any, frozenset[str]]]] = {}


def _uses_authenticate(dependant: Any, target: Any) -> bool:  # noqa: ANN401
    return any(d.call is target or _uses_authenticate(d, target) for d in getattr(dependant, "dependencies", []))


def authenticates_before_handler(app: Any, method: str, path: str) -> bool:  # noqa: ANN401
    """True when the route that serves (method, path) authenticates the caller through ``auth.request_context.authenticate`` before its handler runs. For such a route the guard does not
    answer by itself: it records the problem and ``authenticate`` raises the 422 once the caller is known, so an anonymous caller always gets 401 and learns nothing about what the guard
    rejects. Any route that does not (login, token refresh, SCIM, callbacks, the worker's per-run endpoints) and any unknown path keeps the immediate 422: the safe default."""
    table = _AUTH_TABLES.get(id(app))
    if table is None:
        from triagepilot_api.auth.request_context import authenticate
        from triagepilot_api.core.openapi_extras import _api_routes, _template_regex

        table = [(_template_regex(template), frozenset(route.methods or ())) for route, template in _api_routes(app) if _uses_authenticate(route.dependant, authenticate)]
        _AUTH_TABLES[id(app)] = table
    return any(rx.match(path) and method in methods for rx, methods in table)


class InputGuardMiddleware:
    """422 for control characters in the path, the query string or a JSON body, before routing, authentication or any handler runs (see the module docstring)."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        defer = False  # leave the 422 to authenticate() (see authenticates_before_handler)
        problem = path_problem(scope.get("path", "")) or query_problem(scope.get("query_string", b""))
        if problem:
            app = scope.get("app")
            if app is None or not authenticates_before_handler(app, scope["method"], scope.get("path", "")):
                await self._reject(scope, send, problem)
                return
            defer = True
            scope.setdefault("state", {})["input_problem"] = problem
        if scope["method"] in _BODY_METHODS and _is_json(scope):
            chunks: list[bytes] = []
            more = True
            while more:  # buffered once; BodyLimitMiddleware (outside this one) already bounds how much can arrive
                msg = await receive()
                if msg["type"] == "http.disconnect":
                    return
                chunks.append(msg.get("body", b""))
                more = msg.get("more_body", False)
            raw = b"".join(chunks)
            problem = body_problem(raw)
            if problem:
                app = scope.get("app")
                if defer or app is None or not authenticates_before_handler(app, scope["method"], scope.get("path", "")):
                    if not defer:
                        await self._reject(scope, send, problem)
                        return
                else:
                    scope.setdefault("state", {})["input_problem"] = problem
            sent = False

            async def replay() -> Message:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": raw, "more_body": False}
                return await receive()  # after the body: the real channel, so a disconnect still surfaces

            await self.app(scope, replay, send)
            return
        await self.app(scope, receive, send)

    @staticmethod
    async def _reject(scope: Scope, send: Send, details: list[dict[str, Any]]) -> None:
        rid = (scope.get("state") or {}).get("request_id") or "req_rejected"
        if scope.get("path", "").startswith("/scim/"):  # RFC 7644 3.12: a SCIM client gets a SCIM error (400 invalidValue, application/scim+json), never the console's envelope
            body = json.dumps({"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "400", "scimType": "invalidValue", "detail": MESSAGE}).encode()
            await send({"type": "http.response.start", "status": 400, "headers": [(b"content-type", b"application/scim+json"), (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})
            return
        body = json.dumps({"error": {"code": "VALIDATION_ERROR", "message": "Request validation failed", "details": details}, "meta": {"request_id": rid}}).encode()
        await send({"type": "http.response.start", "status": 422, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})
