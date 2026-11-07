"""Capture real API responses from a running stack and check each one against the OpenAPI schema the API itself publishes.

    uv run python scripts/capture_live_responses.py --base-url https://triagepilot.localhost:8443 --ca-file deploy/prod/certs/caddy-root.crt \\
        --email <a user in the tenant's Keycloak realm> --password-file <file> [--out data/captures]

Replaces the old fixture exporters. Nothing is generated: the script signs in through Keycloak (scripts/keycloak_login.py), reads /openapi.json, calls
every GET operation that needs no input (and the detail operation of each list, using an id taken from that real list response), and writes one
file per call: the request, the status, the response body and whether it validates against the operation's declared 200 response schema.
Output goes under ``data/`` (git-ignored): a capture holds real tenant data and is never committed.

Exit code 1 if any response fails its schema or any call returns 5xx; 0 otherwise. The summary lists what was skipped and why (an operation that
needs a query parameter or an id the data does not hold is skipped, not guessed).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import jsonschema_rs
from keycloak_login import SignInError, sign_in

ROOT = Path(__file__).resolve().parents[1]
_PARAM = re.compile(r"\{([^}]+)\}")


def _schema_for(spec: dict, op: dict, status: str) -> dict | None:
    content = ((op.get("responses") or {}).get(status) or {}).get("content", {}).get("application/json")
    if not content or "schema" not in content:
        return None
    return {**content["schema"], "components": spec.get("components", {})}  # lets "#/components/schemas/X" resolve inside the one document


def _validate(schema: dict, body: object) -> list[str]:
    validator = jsonschema_rs.validator_for(schema)
    return [f"{'/'.join(str(p) for p in e.instance_path) or '<root>'}: {e.message}"[:300] for e in validator.iter_errors(body)][:5]


def _slug(method: str, path: str) -> str:
    return method.lower() + "_" + re.sub(r"[^A-Za-z0-9]+", "_", path).strip("_")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default="https://triagepilot.localhost:8443")
    ap.add_argument("--ca-file", help="CA bundle to trust (the stack's local CA root)")
    ap.add_argument("--email", required=True)
    ap.add_argument("--password-file", help="file holding the Keycloak password (else $TP_CAPTURE_PASSWORD)")
    ap.add_argument("--out", default=str(ROOT / "data" / "captures"))
    a = ap.parse_args(argv)
    verify: bool | str = a.ca_file or True
    try:
        password = Path(a.password_file).read_text(encoding="utf-8").strip() if a.password_file else os.environ["TP_CAPTURE_PASSWORD"]
        session = sign_in(a.base_url, a.email, password, verify=verify)
    except (KeyError, OSError):
        print("no password: pass --password-file or set TP_CAPTURE_PASSWORD", file=sys.stderr)
        return 2
    except (SignInError, httpx.HTTPError) as e:
        print(f"cannot sign in through Keycloak: {e}", file=sys.stderr)
        return 2

    out = Path(a.out) / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=True)
    summary: list[dict] = []
    bad = 0
    with httpx.Client(base_url=a.base_url, timeout=60, verify=verify, headers=session.headers) as c:
        spec = c.get("/openapi.json").json()
        ops = [(p, op) for p, item in sorted(spec["paths"].items()) for m, op in item.items() if m == "get"]
        list_items: dict[str, object] = {}

        def call(path: str, op: dict, query: dict | None = None) -> None:
            nonlocal bad
            t0 = time.perf_counter()
            r = c.get(path, params=query)
            ms = (time.perf_counter() - t0) * 1000
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else None
            schema = _schema_for(spec, op, str(r.status_code))
            errors = _validate(schema, body) if schema is not None and body is not None else []
            declared = str(r.status_code) in (op.get("responses") or {})
            ok = r.status_code < 500 and not errors and declared
            bad += 0 if ok else 1
            rec = {"request": {"method": "GET", "path": path, "query": query or {}}, "status": r.status_code, "elapsed_ms": round(ms, 1),
                   "status_declared_in_openapi": declared, "schema_valid": not errors, "schema_errors": errors, "response": body}
            (out / f"{_slug('GET', path)}.json").write_text(json.dumps(rec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            summary.append({k: rec[k] for k in ("request", "status", "elapsed_ms", "status_declared_in_openapi", "schema_valid")} | {"errors": errors})
            if isinstance(body, dict) and isinstance(body.get("data"), list) and body["data"] and isinstance(body["data"][0], dict):
                list_items[path] = body["data"][0]

        for path, op in ops:  # list/summary endpoints first: they supply the ids for the detail endpoints
            if _PARAM.search(path):
                continue
            required = [p["name"] for p in op.get("parameters", []) if p.get("required") and p.get("in") in ("query", "header")]
            if required:
                summary.append({"request": {"method": "GET", "path": path}, "skipped": f"needs required parameter(s): {', '.join(required)}"})
                continue
            call(path, op)
        for path, op in ops:
            params = _PARAM.findall(path)
            if len(params) != 1 or not path.endswith("{" + params[0] + "}"):
                if params:
                    summary.append({"request": {"method": "GET", "path": path}, "skipped": "path needs more than the one id a list provides"})
                continue
            parent = path[: path.rindex("/")]
            item = list_items.get(parent)
            if not isinstance(item, dict) or "id" not in item:
                summary.append({"request": {"method": "GET", "path": path}, "skipped": f"no real item in {parent} to take an id from"})
                continue
            if any(p.get("required") and p.get("in") in ("query", "header") for p in op.get("parameters", [])):
                summary.append({"request": {"method": "GET", "path": path}, "skipped": "needs a required query/header parameter"})
                continue
            call(path.replace("{" + params[0] + "}", str(item["id"])), op)

    (out / "_summary.json").write_text(json.dumps({"base_url": a.base_url, "user": a.email, "at": datetime.now(UTC).isoformat(), "calls": summary}, indent=2) + "\n", encoding="utf-8")
    called = [s for s in summary if "status" in s]
    print(f"captured {len(called)} responses, skipped {len(summary) - len(called)}, failing {bad}; written to {out}")
    for s in summary:
        if "status" in s and (s["status"] >= 500 or s["errors"] or not s["status_declared_in_openapi"]):
            print(f"FAIL {s['request']['path']} -> {s['status']} declared={s['status_declared_in_openapi']} {s['errors'][:2]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
