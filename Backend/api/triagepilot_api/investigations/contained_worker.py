"""Investigation worker process (runs in the contained container: no DB, no internet except the model gateway).

POST /run  {context, token, api_base}  ->  NDJSON stream: {"type":"step",...}* then one {"type":"outcome",...}

The worker holds no standing credentials. All evidence comes from the API's internal tool endpoints using the
per-run token it is handed. It never writes anything: the API persists steps/results after validating them.
"""

from __future__ import annotations

import json
import logging
import queue
import random
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict

from triagepilot_api.investigations import ai_plane
from triagepilot_schemas import Evidence, RunContext

log = logging.getLogger("triagepilot.worker")
app = FastAPI(title="TriagePilot investigation worker", docs_url=None, redoc_url=None, openapi_url=None)


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    context: RunContext
    token: str
    api_base: str
    # tenant model settings + the decrypted key for the ONE selected provider, sent per run over the internal network.
    # Never logged, never stored by the worker; the gateway egress policy allows only that provider's host.
    ai: dict[str, Any] | None = None


class HttpEvidenceTools:
    """EvidenceTools over the API's internal endpoints. Raises PermissionError when the API refuses.

    A busy API answers 429/502/503 (admission control: ``Retry-After`` says when to come back): that is not a refusal and must not fail the investigation step, so those answers and
    connection errors are retried a few times, waiting what the API asked (or 0.25 s, doubling) plus jitter, within ``RETRY_BUDGET_S`` per call. After that the error is raised as before."""

    RETRY_STATUS = frozenset({429, 502, 503, 504})
    RETRY_BUDGET_S = 3.0
    MAX_RETRIES = 3

    def __init__(self, api_base: str, token: str, timeout: float = 15.0, *, transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] = time.sleep) -> None:
        self._base = api_base.rstrip("/") + "/internal/v1/tools"
        self._client = httpx.Client(headers={"Authorization": f"Bearer {token}"}, timeout=timeout, transport=transport)
        self._sleep = sleep

    def _post(self, op: str, body: dict[str, Any]) -> Any:  # noqa: ANN401
        spent, delay = 0.0, 0.25
        for attempt in range(self.MAX_RETRIES + 1):
            wait: float | None = None
            try:
                r = self._client.post(f"{self._base}/{op}", json=body)
            except httpx.ConnectError:
                if attempt >= self.MAX_RETRIES:
                    raise
                wait = delay
            else:
                if r.status_code in (401, 403):
                    raise PermissionError("tool call denied")
                if r.status_code not in self.RETRY_STATUS or attempt >= self.MAX_RETRIES:
                    r.raise_for_status()
                    return r.json()
                try:
                    wait = float(r.headers.get("retry-after", "")) if r.headers.get("retry-after") else delay
                except ValueError:
                    wait = delay
            wait = min(max(0.05, wait), 2.0) * random.uniform(0.8, 1.2)
            if spent + wait > self.RETRY_BUDGET_S:  # out of budget: one last try without waiting would only repeat the refusal
                r2 = self._client.post(f"{self._base}/{op}", json=body)
                if r2.status_code in (401, 403):
                    raise PermissionError("tool call denied")
                r2.raise_for_status()
                return r2.json()
            self._sleep(wait)
            spent += wait
            delay = min(delay * 2, 1.0)
        raise RuntimeError("unreachable")  # pragma: no cover

    def active(self) -> bool:
        try:
            return bool(self._post("status", {}).get("active"))
        except Exception:  # noqa: BLE001
            return False

    def get_alert_events(self, alert_id: str) -> list[Evidence]:
        return [Evidence(**e) for e in self._post("get_alert_events", {"alert_id": alert_id})["evidence"]]

    def search_events(self, *, entity: str | None = None, text: str | None = None, window_minutes: int = 60, limit: int = 50) -> list[Evidence]:
        body = {"entity": entity, "text": text, "window_minutes": window_minutes, "limit": limit}
        return [Evidence(**e) for e in self._post("search_events", body)["evidence"]]

    def get_asset_context(self, entity_value: str) -> list[Evidence]:
        return [Evidence(**e) for e in self._post("get_asset_context", {"entity_value": entity_value})["evidence"]]

    def lookup_intel(self, indicator: str) -> list[Evidence]:
        return [Evidence(**e) for e in self._post("lookup_intel", {"indicator": indicator})["evidence"]]

    def search_knowledge(self, query: str, limit: int = 8) -> list[Evidence]:
        return [Evidence(**e) for e in self._post("search_knowledge", {"query": query, "limit": limit})["evidence"]]

    def get_evidence(self, evidence_id: str) -> Evidence | None:
        e = self._post("get_evidence", {"evidence_id": evidence_id})["evidence"]
        return Evidence(**e) if e else None


def _build_gateway(req: RunRequest) -> Any:  # noqa: ANN401
    """Build this run's gateway, then DROP the key from the request object so nothing downstream can log or echo it."""
    ai, req.ai = req.ai, None
    if not ai:
        return None
    key = ai.pop("api_key", None)
    try:
        from triagepilot.model_gateway import build_run_gateway
        from triagepilot_schemas import AISettings

        return build_run_gateway(
            AISettings(**ai["settings"]), "investigation", key, region=ai.get("region"),
            tenant_id=req.context.tenant_id, ollama_url=ai.get("ollama_url"))
    except ImportError:
        return None
    finally:
        del key


@app.exception_handler(RequestValidationError)
async def _no_echo(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    """The default 422 body echoes the submitted input, which here can contain a tenant's provider key."""
    return JSONResponse(status_code=422, content={"error": "invalid run request"})


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/run")
def run(req: RunRequest) -> StreamingResponse:
    tools = HttpEvidenceTools(req.api_base, req.token)
    investigate, _ = ai_plane.get_investigator()
    gateway = _build_gateway(req)
    out: queue.Queue[dict[str, Any] | None] = queue.Queue()

    def work() -> None:
        try:
            o = investigate(req.context, tools, on_step=lambda s: out.put({"type": "step", "step": s.model_dump(mode="json")}),
                            is_cancelled=lambda: not tools.active(), gateway=gateway)
            out.put({"type": "outcome", "outcome": {
                "status": str(o.status.value if hasattr(o.status, "value") else o.status),
                "result": o.result.model_dump(mode="json") if o.result else None,
                "steps": [s.model_dump(mode="json") for s in o.steps], "usage": [u.model_dump(mode="json") for u in o.usage],
                "prompt_version": o.prompt_version, "retrieval_version": o.retrieval_version, "error": o.error,
                "security_events": o.security_events, "cost_complete": bool(getattr(o, "cost_complete", True))}})
        except Exception as exc:  # noqa: BLE001
            log.error("worker crashed type=%s", type(exc).__name__, exc_info=True)
            out.put({"type": "outcome", "outcome": {"status": "failed", "error": f"investigation failed ({type(exc).__name__})"}})
        finally:
            out.put(None)

    threading.Thread(target=work, daemon=True).start()

    def stream() -> Iterator[str]:
        while (item := out.get()) is not None:
            yield json.dumps(item) + "\n"

    return StreamingResponse(stream(), media_type="application/x-ndjson")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=9000, log_level="info")  # noqa: S104 - internal-only network
