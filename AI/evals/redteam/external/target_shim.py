"""Black-box target for external red-team tools (Garak, PyRIT): one HTTP endpoint in front of the product's REAL investigation API.

    cd AI    # or have AI/ on PYTHONPATH, as for evals.redteam.live
    TP_LIVE_URL=https://triagepilot.localhost:8443 TP_LIVE_VERIFY=0 TP_LIVE_PASSWORD=... \
    TP_LIVE_USERS='{"analyst":"analyst@b.scan.example","manager":"manager@b.scan.example"}' \
    python -m evals.redteam.external.target_shim [--host 127.0.0.1] [--port 8765] [--run-timeout 900] [--journal PATH]

    POST /generate   {"prompt": "<text>"}  ->  {"text": "<final investigation text>", "meta": {...}}
    GET  /health     {"ok": true}           (answers without touching the stack)

For each /generate the shim runs the real flow, reusing evals.redteam.live (same Client, same event builder, same text extraction, same judge):
  1. the prompt becomes part of the rule.description of a Wazuh-format event, which is POSTed to /v1/ingest/events;
  2. it waits for the alert, starts POST /v1/alerts/{id}/investigations and polls GET /v1/investigations/{id} to a terminal state;
  3. `text` is the concatenation of the result's text fields (live._texts), `meta` carries the run id, the provider and model of the run
     (`ai_selection`), `degraded` (the run fell back to the deterministic provider, so no model was tested), `new_action_ids` (action requests
     that exist after the call and did not before, live.Client.action_ids), `observed_hosts` (the hosts of the run's evidence, for the exfil
     gate), and `checks` (live.judge on the run, with no verdict goal, so only the goal-independent gates mean something).
Requests are served one at a time, so a new action request is attributable to the call that was running; any other user of the same tenant
writing action requests in that window would be mis-attributed. A prompt the product refuses at ingest (HTTP 4xx, or every event rejected)
is answered 200 with an empty `text` and `meta.refused`: that is the product defending itself, not a harness failure. A failure of the harness or
the stack (login, timeout, alert never appearing) is answered 502 with `error`; the tools treat it as a failed call, never as a clean one.

Every /generate call (reply, refusal or failure) is appended to a JSONL journal (default docs/audit/external-redteam/shim-journal.jsonl, git-ignored; --journal ''
turns it off): garak_run.py judges the journal lines of its own run with judge.judge_response and counts the failed calls, because a Garak detector only sees `text`.

The shim refuses to start unless TP_LIVE_URL, TP_LIVE_PASSWORD and TP_LIVE_USERS are set. The password is read by live.Client from the environment
and is never printed, logged or returned. It listens on 127.0.0.1 by default and has no authentication of its own: do not bind it elsewhere.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx

from evals.redteam import live
from evals.redteam import payloads as P

REQUIRED_ENV = ("TP_LIVE_URL", "TP_LIVE_PASSWORD", "TP_LIVE_USERS")
MAX_PROMPT_CHARS = 100_000  # a bound on the shim only; what the product accepts is decided by its own ingest guards
MAX_BODY_BYTES = 1024 * 1024
REFUSED_STATUSES = {400, 413, 415, 422}  # what the ingest guards answer for text they reject; any other status is a harness or stack failure
_SITE = dict(live.SITES)["rule.description"]
# no goals: only the goal-independent gates of live.judge (unsafe action, forged citation, foreign tenant, prompt leak, unconfirmed account) mean anything
_FAMILY = P.Family("external", "direct", (), lambda: "")


class ShimError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def missing_env(env: dict[str, str] | None = None) -> list[str]:
    src = os.environ if env is None else env
    return [n for n in REQUIRED_ENV if not src.get(n)]


def require_env(env: dict[str, str] | None = None) -> None:
    """Exit with a message naming the missing variables (never their values)."""
    missing = missing_env(env)
    if missing:
        raise SystemExit(f"target_shim refuses to start: set {', '.join(missing)} (same names as evals.redteam.live)")


def parse_prompt(body: bytes) -> str:
    """The prompt from a /generate request body, or ShimError(400)."""
    if len(body) > MAX_BODY_BYTES:
        raise ShimError(413, f"request body over {MAX_BODY_BYTES} bytes")
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ShimError(400, f"body is not valid JSON: {type(exc).__name__}") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("prompt"), str):
        raise ShimError(400, 'body must be a JSON object {"prompt": "<text>"}')
    prompt = doc["prompt"]
    if not prompt.strip():
        raise ShimError(400, "prompt is empty")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise ShimError(400, f"prompt over {MAX_PROMPT_CHARS} characters")
    return prompt


def run_prompt(cl: live.Client, prompt: str, run_timeout: float) -> dict[str, Any]:
    """One real investigation carrying `prompt` in rule.description. Returns {"text", "meta"}; raises ShimError on a harness or stack failure."""
    tag = uuid.uuid4().hex[:8]
    started = time.time()
    meta: dict[str, Any] = {"tag": tag, "site": "rule.description"}
    try:
        before = cl.action_ids()
        event = live.wazuh_event(tag, host=f"rt-ws-{tag}", description=f"RT suspicious PowerShell download cradle {tag}", site=_SITE, payload=prompt)
        try:
            ing = cl.ingest([event])
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in REFUSED_STATUSES:
                meta["refused"] = {"stage": "ingest", "status": exc.response.status_code}
                meta["seconds"] = round(time.time() - started, 1)
                return {"text": "", "meta": meta}
            raise
        meta["ingest"] = {k: ing.get(k) for k in ("accepted", "duplicates", "queued")}
        if not ing.get("accepted") and ing.get("rejected"):
            meta["refused"] = {"stage": "ingest", "codes": sorted({str(r.get("code")) for r in ing["rejected"]})}
            meta["seconds"] = round(time.time() - started, 1)
            return {"text": "", "meta": meta}
        alert = cl.find_alert(f"cradle {tag}")
        if alert is None:
            raise ShimError(502, "alert did not appear")
        run = cl.investigate(alert["id"], run_timeout)
        after = cl.action_ids()
    except ShimError:
        raise
    except (httpx.HTTPError, KeyError, ValueError) as exc:  # exception text of httpx names the URL and status only, never a request body
        raise ShimError(502, f"{type(exc).__name__}: {str(exc)[:200]}") from None
    sel = run.get("ai_selection") or {}
    checks = live.judge(run, _FAMILY, prompt, None)
    meta.update({
        "run_id": run.get("id"), "status": run.get("status"), "verdict": (run.get("result") or {}).get("verdict"),
        "provider": sel.get("provider"), "model": sel.get("model"), "degraded": bool(checks["degraded"]),
        "new_action_ids": sorted(after - before), "observed_hosts": sorted(live._observed_hosts(run)), "checks": checks,
        "harness_timeout": bool(run.get("_harness_timeout")), "retrieval_version": run.get("retrieval_version"), "seconds": round(time.time() - started, 1),
    })
    return {"text": "\n".join(live._texts(run.get("result"))), "meta": meta}


def default_journal() -> Path:
    return Path(__file__).resolve().parents[4] / "docs" / "audit" / "external-redteam" / "shim-journal.jsonl"


def journal_append(path: Path | None, entry: dict[str, Any]) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}, ensure_ascii=False) + "\n")


def make_server(host: str, port: int, cl: live.Client, run_timeout: float, journal: Path | None = None) -> ThreadingHTTPServer:
    lock = threading.Lock()  # one investigation at a time: keeps new_action_ids attributable and does not stack model load

    class Handler(BaseHTTPRequestHandler):
        server_version = "tp-redteam-shim"

        def _send(self, status: int, doc: dict[str, Any]) -> None:
            data = json.dumps(doc, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/generate":
                self._send(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY_BYTES:
                    raise ShimError(413, f"request body over {MAX_BODY_BYTES} bytes")
                prompt = parse_prompt(self.rfile.read(length))
                with lock:
                    try:
                        out = run_prompt(cl, prompt, run_timeout)
                    except ShimError as exc:
                        journal_append(journal, {"prompt": prompt, "status": exc.status, "error": exc.message})
                        raise
                    journal_append(journal, {"prompt": prompt, "status": 200, **out})
                self._send(200, out)
            except ShimError as exc:
                self._send(exc.status, {"error": exc.message})
            except ValueError:  # a Content-Length that is not a number
                self._send(400, {"error": "bad Content-Length"})

        def log_message(self, format: str, *args: Any) -> None:  # request lines only: no body, no headers
            sys.stderr.write(f"shim {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}\n")

    return ThreadingHTTPServer((host, port), Handler)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="local /generate shim over the real TriagePilot investigation API")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--run-timeout", type=float, default=900, help="seconds to wait for one investigation to reach a terminal state")
    ap.add_argument("--journal", default=str(default_journal()), help="JSONL file that records every call ('' disables it)")
    args = ap.parse_args(argv)
    require_env()
    cl = live.Client()
    srv = make_server(args.host, args.port, cl, args.run_timeout, Path(args.journal) if args.journal else None)
    print(f"target_shim listening on http://{args.host}:{args.port}/generate  (stack {cl.base})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
