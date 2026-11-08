"""FastAPI application factory."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import JSONResponse, Response

from triagepilot.telemetry import RedactingFilter, new_request_id
from triagepilot_api.core import latency as perf
from triagepilot_api.core import metrics, openapi_extras, otel, prod_config, readiness
from triagepilot_api.core.config import Settings, get_settings
from triagepilot_api.core.envelope import ERROR_RESPONSES
from triagepilot_api.core.errors import install_error_handlers
from triagepilot_api.core.http_hardening import (
    BodyLimitMiddleware,
    InflightLimitMiddleware,
    QueryGuardMiddleware,
    SecurityHeadersMiddleware,
)
from triagepilot_api.core.input_guard import InputGuardMiddleware
from triagepilot_api.core.metrics import MetricsMiddleware
from triagepilot_api.db.base import init_engine, system_session
from triagepilot_api.intake import async_intake as intake
from triagepilot_api.investigations import runs
from triagepilot_api.routes.auth import login as auth
from triagepilot_api.routes.auth import scim, sessions_me
from triagepilot_api.routes.auth import users as admin_users
from triagepilot_api.routes.core import csp_report, platform, platform_status, security_posture
from triagepilot_api.routes.detection import agents, alerts, detectors, hunts, intel, rules, scans
from triagepilot_api.routes.detection import incidents_agents as agentic
from triagepilot_api.routes.intake import connectors, dead_letters, ingest
from triagepilot_api.routes.investigations import ai_models as ai
from triagepilot_api.routes.investigations import investigations, knowledge_docs
from triagepilot_api.routes.investigations import worker_internal as internal
from triagepilot_api.routes.reporting import reports
from triagepilot_api.routes.response import action_callbacks, actions
from triagepilot_api.routes.tenancy import network_labels
from triagepilot_api.routes.tenancy import scoring_policy as scoring
from triagepilot_api.routes.trust import audit_export, audit_sink
from triagepilot_api.routes.trust import data_lifecycle as admin_data
from triagepilot_api.routes.work import case_tasks, cases, notification_rules, notifications, ticketing


def _scheduler_loop(stop: threading.Event, interval_s: float = 60.0) -> None:
    """In-process report scheduler tick. Creates due reports only; nothing is ever sent to recipients."""
    from triagepilot_api.reporting.service import run_due_schedules
    from triagepilot_api.trust import leases

    log = logging.getLogger("triagepilot.scheduler")
    ttl = interval_s * 2.5  # a holder that dies is replaced after at most this long
    while not stop.wait(interval_s):
        try:
            # only the process holding the "report-scheduler" lease ticks, so two API processes never create each report twice
            leases.tick_if_leader("report-scheduler", run_due_schedules, ttl_s=ttl)
        except Exception:  # noqa: BLE001
            log.error("scheduler tick failed", exc_info=True)
    try:
        leases.release("report-scheduler")  # clean shutdown: hand over immediately
    except Exception:  # noqa: BLE001
        pass


def boot_recovery() -> bool:
    """Re-enqueue the investigation runs a previous process left queued (no-op in sync/test mode). It is a sweep of the whole database, so ONE process of a (re)starting
    fleet does it: the holder of the ``boot-recovery`` lease, left to expire so the siblings that boot next to it skip it (every uvicorn child used to scan every tenant
    and re-queue the same runs). True when this process ran it."""
    from triagepilot_api.trust import leases

    if not leases.try_acquire("boot-recovery", ttl_s=120.0):
        return False
    runs.recover()
    return True


def _rollup_loop(stop: threading.Event, interval_s: float = 5.0) -> None:
    """Folds the write path's dirty-bucket marks into the metric rollups (and builds tenants that have none). Leader-only: one flusher at a time, and no request ever waits
    for it. While marks remain it runs back to back."""
    from triagepilot_api.reporting import rollups
    from triagepilot_api.trust import leases

    log = logging.getLogger("triagepilot.rollups")
    while not stop.is_set():
        busy = False
        try:
            busy = bool(leases.try_acquire("rollup-flusher", ttl_s=interval_s * 6) and rollups.flush_dirty())
        except Exception:  # noqa: BLE001
            log.error("rollup flush failed", exc_info=True)
        if not busy:
            stop.wait(interval_s)
    try:
        leases.release("rollup-flusher")
    except Exception:  # noqa: BLE001
        pass


def _audit_chain_loop(stop: threading.Event) -> None:
    """Links the audit events that requests only INSERTed into each tenant's hash chain (audit.run_due), every ``audit_chain_interval_s``. Leader-only: ONE chainer at a time (lease
    ``audit-chainer``, short ttl so a dead leader is replaced within seconds); no request ever waits for it. While a tenant has more than a batch pending it keeps going."""
    from triagepilot_api.trust import audit, leases

    log = logging.getLogger("triagepilot.audit")
    s = get_settings()
    interval = max(0.2, s.audit_chain_interval_s)
    while not stop.is_set():
        linked = 0
        try:
            if leases.try_acquire("audit-chainer", ttl_s=max(10.0, interval * 10)):
                linked = audit.run_due()
        except Exception:  # noqa: BLE001
            log.error("audit chainer pass failed", exc_info=True)
        if linked < max(1, s.audit_chain_batch):
            stop.wait(interval)
    try:
        leases.release("audit-chainer")  # clean shutdown: hand over immediately
    except Exception:  # noqa: BLE001
        pass


def _connector_loop(stop: threading.Event, interval_s: float = 15.0) -> None:
    """Polls the pull connectors (Wazuh/Elastic), runs queued backfills and fails unconfirmed webhook actions. Leader-only, like the scheduler."""
    from triagepilot_api.detection import incident_refresh
    from triagepilot_api.detection.search_index import searcher
    from triagepilot_api.detectors import state as detector_state
    from triagepilot_api.intake import async_intake as intake
    from triagepilot_api.intake import connector_runtime
    from triagepilot_api.response import action_callbacks, wazuh_runtime
    from triagepilot_api.trust import audit_sink, leases, retention
    from triagepilot_api.trust import tenant_export as exports
    from triagepilot_api.work import notifications as notifier
    from triagepilot_api.work import ticketing as ticketing_runtime

    log = logging.getLogger("triagepilot.connectors")

    def tick() -> None:
        connector_runtime.run_due()
        action_callbacks.sweep()
        wazuh_runtime.settle_due()  # Wazuh active response: executed only once the manager's own alert confirms the agent ran it
        notifier.run_due()
        audit_sink.run_due()
        retention.sweep_all()
        detector_state.sweep_all()  # expired, long-untouched detector state rows (never baselines, never a live repeat window)
        exports.sweep_stuck()  # an export whose process died is failed, not queued for ever
        ticketing_runtime.run_due()  # Jira / ServiceNow ticket outbox (retries with backoff, per-attempt history)
        if intake.resolve_mode() == "async":
            intake.sweep()  # accepted-but-unqueued events are re-published
            incident_refresh.sweep_stale()  # a tenant whose incident marks nobody is draining (leader only)

    while not stop.wait(interval_s):
        try:
            leases.tick_if_leader("connector-poller", tick, ttl_s=interval_s * 4)
        except Exception:  # noqa: BLE001
            log.error("connector tick failed", exc_info=True)
        try:
            searcher().run_due()  # every process retries ITS OWN undelivered index writes (not leader-only)
        except Exception:  # noqa: BLE001
            log.error("search retry failed", exc_info=True)
    try:
        leases.release("connector-poller")
    except Exception:  # noqa: BLE001
        pass


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    prod_config.assert_boot_safe(settings)  # TP_ENV=prod: refuse to start on an unsafe configuration (lists every problem)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("tp.model_gateway").setLevel(logging.INFO)  # resolved provider is logged once per process (name only)
    for h in logging.getLogger().handlers:
        h.addFilter(RedactingFilter())  # secrets/tokens never reach logs

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        otel.instrument_engine(init_engine(settings))
        otel.instrument_httpx()
        if settings.env == "prod":  # the seeded demo accounts must never exist in a production database
            with system_session() as _db:
                prod_config.assert_no_demo_users(_db)
        try:
            boot_recovery()
        except Exception:  # noqa: BLE001 - a recovery problem (e.g. schema not migrated yet) must not stop the API from starting
            logging.getLogger("triagepilot.run_executor").warning("run recovery skipped", exc_info=True)
        from triagepilot_api.core import profiler

        profiler.start("api", settings)  # TP_PROFILE_HZ > 0 only
        stop = threading.Event()
        if intake.resolve_mode(settings) == "async" and settings.intake_consumers > 0:
            intake.start_consumers(stop, settings.intake_consumers)  # normalize -> score -> correlate in batches (or run `python -m triagepilot_api.intake.worker` elsewhere)
        if settings.scheduler_enabled:
            threading.Thread(target=_scheduler_loop, args=(stop,), name="report-scheduler", daemon=True).start()
            threading.Thread(target=_connector_loop, args=(stop,), name="connector-poller", daemon=True).start()
            threading.Thread(target=_rollup_loop, args=(stop,), name="rollup-flusher", daemon=True).start()
            if settings.audit_chain_mode == "deferred":
                threading.Thread(target=_audit_chain_loop, args=(stop,), name="audit-chainer", daemon=True).start()
        yield
        stop.set()
        otel.shutdown()  # flush pending spans
        left = runs.shutdown_executor()  # running investigations get run_drain_s to finish; queued ones are recovered next start
        if left.get("queued") or left.get("running"):
            logging.getLogger("triagepilot.run_executor").warning("shutdown with runs outstanding: %s", left)

    expose = settings.expose_openapi if settings.expose_openapi is not None else settings.env != "prod"  # no schema/docs UI in prod by default
    app = FastAPI(
        title="TriagePilot AI API", version="1.0.0", lifespan=lifespan,
        redirect_slashes=False,  # a 307 to an absolute URL breaks behind the dev proxy; /v1/x/ is simply 404
        description=("Phase 1 REST API. Contract: docs/contracts/api.md. "
                     "Contract change 2026-11-07 (MITRE ATT&CK v20): the chain stage 'defense_evasion' is split into 'stealth' and 'defense_impairment'; 'defense_evasion' stays readable "
                     "on stored incidents but is no longer produced. Technique ids are shown as the current ATT&CK id with the id the sensor reported (revoked ids resolve to their "
                     "replacement, unknown ids are kept as given). Threat-intel endpoints answer 503 INTEL_UNAVAILABLE when the CISA KEV / ATT&CK datasets are missing or fail "
                     "their checksum; no substitute data is served."),
        docs_url="/docs" if expose else None, redoc_url=None, openapi_url="/openapi.json" if expose else None,
        responses=ERROR_RESPONSES,  # every operation declares the error statuses it can answer, all in the one error envelope
    )
    openapi_extras.install(app)  # facts the handlers enforce but FastAPI cannot see (the Idempotency-Key header)
    app.add_middleware(InflightLimitMiddleware)  # requests in flight <= DB pool size: no connection-held-while-waiting-for-a-thread deadlock
    app.add_middleware(MetricsMiddleware)  # RED per route template; sits inside the security headers so it times the real handler work
    app.add_middleware(InputGuardMiddleware)  # 422 on NUL / C0 control characters and lone surrogates in the path, query or JSON body (Q-9), before routing and auth
    app.add_middleware(QueryGuardMiddleware)  # 400 on a repeated or excessive query parameter, before routing and auth
    app.add_middleware(BodyLimitMiddleware)  # innermost of ours: 413 on the streamed byte count, not only on Content-Length
    app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=5)  # responses >= 1 KB; SSE streams are skipped by Starlette
    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True,  # explicit origins only (never "*": the prod profile refuses it)
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Reauth-Token", "If-Match"],
        expose_headers=["X-Request-ID", "Idempotent-Replay", "Server-Timing", "Retry-After"],
    )
    app.add_middleware(SecurityHeadersMiddleware)  # outermost: every response, including errors and CORS preflights, carries the headers

    @app.middleware("http")
    async def request_id_and_limits(request: Request, call_next):  # noqa: ANN001, ANN202
        rid = new_request_id()
        request.state.request_id = rid
        timing = perf.start_request()
        t0 = time.perf_counter()
        response: Response = await call_next(request)
        response.headers["Server-Timing"] = perf.server_timing(timing, (time.perf_counter() - t0) * 1000)
        response.headers["X-Request-ID"] = rid
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        return response

    install_error_handlers(app)
    for module in (auth, platform, connectors, ingest, alerts, investigations, cases, actions, agentic, hunts, intel, reports, ai, admin_users, action_callbacks, notifications, audit_sink, network_labels, scoring, rules, admin_data, audit_export, dead_letters, case_tasks, ticketing, knowledge_docs, sessions_me, security_posture, platform_status, detectors, scans, agents, notification_rules):
        app.include_router(module.router, prefix="/v1")
    app.include_router(scim.router)  # SCIM 2.0 (per-tenant bearer token), outside /v1 because IdPs expect /scim/v2
    app.include_router(csp_report.router)  # /csp-report: browsers\' CSP violation reports, bounded per address and for the whole API (no login)
    app.include_router(internal.router)  # per-run-token endpoints for the contained worker (not in OpenAPI)

    @app.get("/metrics", include_in_schema=False)
    def prometheus_metrics(request: Request) -> Response:
        if not metrics.allowed(request):  # internal network only; do not even reveal that the route exists
            return JSONResponse({"error": {"code": "NOT_FOUND", "message": "route not found", "details": []}, "meta": {"request_id": "req_none"}}, status_code=404)
        body, ctype = metrics.render()
        return Response(body, media_type=ctype, headers={"Cache-Control": "no-store"})

    otel.setup(app, settings)  # tracing is on only when TP_OTEL_ENDPOINT is set

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}  # liveness: the process is up

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> Response:
        ok_, checks = readiness.check()  # readiness: db reachable, migrations at head, queue up. No data, only check names.
        return JSONResponse({"status": "ready" if ok_ else "unavailable", "checks": checks}, status_code=200 if ok_ else 503,
                            headers={"Cache-Control": "no-store"})

    return app


app = create_app()
