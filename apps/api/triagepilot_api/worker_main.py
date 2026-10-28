"""Investigation worker process (runs in the contained container: no DB, no internet except the model gateway).

POST /run  {context, token, api_base}  ->  NDJSON stream: {"type":"step",...}* then one {"type":"outcome",...}

The worker holds no standing credentials. All evidence comes from the API's internal tool endpoints using the
per-run token it is handed. It never writes anything: the API persists steps/results after validating them.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
from collections.abc import Iterator
from typing import Any

import httpx
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict
from triagepilot_schemas import Evidence, RunContext

from . import ai_plane

log = logging.getLogger("triagepilot.worker")
app = FastAPI(title="TriagePilot investigation worker", docs_url=None, redoc_url=None, openapi_url=None)


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    context: RunContext
    token: str
    api_base: str


class HttpEvidenceTools:
    """EvidenceTools over the API's internal endpoints. Raises PermissionError when the API refuses."""

    def __init__(self, api_base: str, token: str, timeout: float = 15.0):
        self._base = api_base.rstrip("/") + "/internal/v1/tools"
        self._client = httpx.Client(headers={"Authorization": f"Bearer {token}"}, timeout=timeout)

    def _post(self, op: str, body: dict[str, Any]) -> Any:
        r = self._client.post(f"{self._base}/{op}", json=body)
        if r.status_code in (401, 403):
            raise PermissionError("tool call denied")
        r.raise_for_status()
        return r.json()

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


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/run")
def run(req: RunRequest) -> StreamingResponse:
    tools = HttpEvidenceTools(req.api_base, req.token)
    investigate, _ = ai_plane.get_investigator()
    out: queue.Queue[dict[str, Any] | None] = queue.Queue()

    def work() -> None:
        try:
            o = investigate(req.context, tools, on_step=lambda s: out.put({"type": "step", "step": s.model_dump(mode="json")}),
                            is_cancelled=lambda: not tools.active())
            out.put({"type": "outcome", "outcome": {
                "status": str(o.status.value if hasattr(o.status, "value") else o.status),
                "result": o.result.model_dump(mode="json") if o.result else None,
                "steps": [s.model_dump(mode="json") for s in o.steps], "usage": [u.model_dump(mode="json") for u in o.usage],
                "prompt_version": o.prompt_version, "retrieval_version": o.retrieval_version, "error": o.error,
                "security_events": o.security_events}})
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
