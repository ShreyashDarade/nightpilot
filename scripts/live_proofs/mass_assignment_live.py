#!/usr/bin/env python3
"""Item 15 on the RUNNING stack: on every writable operation, a field the server owns (id, tenant, creator, timestamps, status, role, the fields of its own response) sent in the request body
must be REFUSED (422, "Extra inputs are not permitted" at body.<field>), never applied and never ignored. The same logic as tests/contract/test_api_mass_assignment.py, but over real HTTPS against
the live API, as the tenant-b scan administrator (the control tenant, so a defect could never touch tenant a's lab objects), with every path parameter a non-existent id.

    uv run python scripts/live_proofs/mass_assignment_live.py

The operations that act on the whole deployment or on the caller's own session are not probed (SKIP below: a defect there would be an outage, not a finding; the in-process test covers them).
The OpenAPI document is read from the live server when it serves one, otherwise from the application code of the same commit. Writes deploy/prod/out/live/mass_assignment_live_<date>.json (operation,
status, error code: never a credential). Exit code 0 only if every probed operation refused every injected field.
"""

from __future__ import annotations

import json
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import api_live_check as L  # noqa: E402

sys.path.insert(0, str(L.ROOT / "tests" / "contract"))
from rbac_probe import PATH_ID, resolve, sample  # noqa: E402

METHODS = ("post", "put", "patch", "delete")
ATTACKER_NAMES = ("id", "tenant_id", "tenantId", "created_by", "created_at", "updated_at", "updated_by", "role", "roles", "is_admin", "admin", "permissions", "status", "version",
                  "owner", "password_hash", "secret_ref", "deleted", "__proto__", "constructor")
SKIP = ("/v1/platform/kill-switch", "/v1/platform/kill-switch/release", "/v1/auth/", "/v1/ingest/events", "/v1/scim/", "/v1/action-callbacks/")


def _props(spec: dict, schema: dict | None) -> set[str]:
    if not schema:
        return set()
    schema = resolve(spec, schema)
    for key in ("anyOf", "oneOf", "allOf"):
        if key in schema:
            return set().union(*[_props(spec, s) for s in schema[key]])
    if schema.get("type") == "array":
        return _props(spec, schema.get("items"))
    return set(schema.get("properties", {}))


def _response_props(spec: dict, op: dict) -> set[str]:
    for status in ("200", "201", "202"):
        schema = op.get("responses", {}).get(status, {}).get("content", {}).get("application/json", {}).get("schema")
        if schema:
            data = resolve(spec, schema).get("properties", {}).get("data")
            return _props(spec, data) if data else set()
    return set()


def _body_schema(spec: dict, op: dict) -> dict | None:
    js = op.get("requestBody", {}).get("content", {}).get("application/json")
    return resolve(spec, js["schema"]) if js and "schema" in js else None


def _extra_names(details: list[dict]) -> set[str]:
    return {d["loc"][1] for d in details if len(d.get("loc", [])) >= 2 and d["loc"][0] == "body" and "xtra" in d.get("msg", "")}


def spec() -> tuple[dict, str]:
    st, d, _ = L.call("GET", "/openapi.json")
    if st == 200 and d.get("paths"):
        return d, "the live server"
    from triagepilot_api.main import app  # same commit as the stack: the document the server would serve

    return app.openapi(), "the application code of this commit"


def main() -> int:
    pw = (L.ROOT / "deploy/prod/out/security/.scan-password").read_text().strip()
    token = L.login("admin", pw, tenant="b")
    openapi, source = spec()
    print(f"OpenAPI from {source}: {len(openapi['paths'])} paths")
    checked, failures, rows = 0, [], []
    for path, item in sorted(openapi["paths"].items()):
        if not path.startswith("/v1/") or any(path == s or (s.endswith("/") and path.startswith(s)) for s in SKIP):
            continue
        for method, op in item.items():
            if method not in METHODS or not isinstance(op, dict):
                continue
            schema = _body_schema(openapi, op)
            if schema is None or schema.get("type") != "object":
                continue
            key = f"{method.upper()} {path}"
            names = sorted((_response_props(openapi, op) | set(ATTACKER_NAMES)) - _props(openapi, schema))
            if not names:
                continue
            body = {**sample(openapi, schema), **dict.fromkeys(names, "x")}
            url = path
            for p in op.get("parameters", []):
                if p["in"] == "path":
                    url = url.replace("{" + p["name"] + "}", PATH_ID)
            st, d, _ = L.call(method.upper(), url, token, body, key="mass-" + uuid.uuid4().hex)
            checked += 1
            err = (d.get("error") or {})
            rows.append({"operation": key, "http": st, "error_code": err.get("code")})
            if st != 422:
                failures.append(f"{key}: HTTP {st} (an injected field was not refused) {str(err.get('message'))[:80]}")
                continue
            missing = sorted(set(names) - _extra_names(err.get("details") or []))
            if missing:
                failures.append(f"{key}: not reported as extra: {missing[:6]}")
    print(f"operations probed: {checked}; refused everywhere: {not failures}")
    out = L.OUT / f"mass_assignment_live_{datetime.now(UTC).strftime('%Y%m%d')}.json"
    L.OUT.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"at": datetime.now(UTC).isoformat(), "openapi_from": source, "checked": checked, "failures": failures, "operations": rows}, indent=1) + "\n")
    for f in failures[:30]:
        print("  FAIL", f)
    return 0 if checked >= 35 and not failures else 1  # the in-process test probes 40+; the live pass leaves out the whole-deployment and session operations (SKIP)


if __name__ == "__main__":
    sys.exit(main())
