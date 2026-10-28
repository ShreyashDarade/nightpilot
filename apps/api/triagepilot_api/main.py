"""FastAPI application factory."""

from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.responses import Response
from tp_telemetry import RedactingFilter, new_request_id

from .config import Settings, get_settings
from .db.base import init_engine
from .errors import ApiError, error_response, install_error_handlers
from .routes import (
    actions,
    agentic,
    alerts,
    auth,
    cases,
    connectors,
    hunts,
    ingest,
    intel,
    internal,
    investigations,
    platform,
    reports,
)

MAX_BODY = 8 * 1024 * 1024


def _scheduler_loop(stop: threading.Event, interval_s: float = 60.0) -> None:
    """In-process report scheduler tick. Creates due reports only; nothing is ever sent to recipients."""
    from .report_service import run_due_schedules

    log = logging.getLogger("triagepilot.scheduler")
    while not stop.wait(interval_s):
        try:
            run_due_schedules()
        except Exception:  # noqa: BLE001
            log.error("scheduler tick failed", exc_info=True)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("tp.model_gateway").setLevel(logging.INFO)  # resolved provider is logged once per process (name only)
    for h in logging.getLogger().handlers:
        h.addFilter(RedactingFilter())  # secrets/tokens never reach logs

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        init_engine(settings)
        stop = threading.Event()
        if settings.scheduler_enabled:
            threading.Thread(target=_scheduler_loop, args=(stop,), name="report-scheduler", daemon=True).start()
        yield
        stop.set()

    app = FastAPI(
        title="TriagePilot AI API", version="1.0.0", lifespan=lifespan,
        redirect_slashes=False,  # a 307 to an absolute URL breaks behind the dev proxy; /v1/x/ is simply 404
        description="Phase 1 REST API. Contract: docs/contracts/api.md",
    )
    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Reauth-Token"],
        expose_headers=["X-Request-ID", "Idempotent-Replay"],
    )

    @app.middleware("http")
    async def request_id_and_limits(request: Request, call_next):  # noqa: ANN001, ANN202
        rid = new_request_id()
        request.state.request_id = rid
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_BODY:
            return error_response(request, ApiError("PAYLOAD_TOO_LARGE", "request body too large"))
        response: Response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        return response

    install_error_handlers(app)
    for module in (auth, platform, connectors, ingest, alerts, investigations, cases, actions, agentic, hunts, intel, reports):
        app.include_router(module.router, prefix="/v1")
    app.include_router(internal.router)  # per-run-token endpoints for the contained worker (not in OpenAPI)

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()
