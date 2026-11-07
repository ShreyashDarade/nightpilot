"""OpenTelemetry tracing: HTTP server spans (route template), SQLAlchemy and httpx child spans, manual spans for background work.

Off unless ``TP_OTEL_ENDPOINT`` (OTLP/HTTP, e.g. ``http://otel-collector:4318``) is set. Sampling is ParentBased(TraceIdRatioBased(``TP_OTEL_SAMPLE_RATIO``,
default 0.1 in prod, 1.0 elsewhere)). Spans carry ids, routes, statuses and durations; never request/response bodies, Authorization/cookie headers
or tokens (the instrumentations are not configured to capture headers). The SQL statement text carries placeholders, not parameter values.
Without an endpoint the API calls (``trace.get_current_span()``) are no-ops with negligible cost.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace

from triagepilot_api.core.config import Settings, get_settings

log = logging.getLogger("triagepilot.otel")
_state: dict[str, Any] = {"provider": None, "instrumented": False}
_tracer = trace.get_tracer("triagepilot")


def enabled() -> bool:
    return _state["provider"] is not None


def sample_ratio(s: Settings) -> float:
    if s.otel_sample_ratio is not None:
        return max(0.0, min(1.0, s.otel_sample_ratio))
    return 0.1 if s.env == "prod" else 1.0


def setup(app: Any, settings: Settings | None = None, *, span_exporter: Any = None) -> bool:  # noqa: ANN401
    """Install tracing on ``app``. ``span_exporter`` lets tests capture spans in memory. Returns whether tracing is on."""
    s = settings or get_settings()
    endpoint = s.otel_endpoint
    if not endpoint and span_exporter is None:
        return False
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
    from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased

    resource = Resource.create({"service.name": s.otel_service_name, "service.version": "1.0.0", "deployment.environment": s.env})
    provider = TracerProvider(resource=resource, sampler=ParentBased(TraceIdRatioBased(sample_ratio(s))))
    if span_exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(span_exporter))
    else:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces", timeout=5)))
    _state["provider"] = provider
    global _tracer
    _tracer = provider.get_tracer("triagepilot")  # instrument THIS provider: no process-global state to fight over in tests
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider, excluded_urls="healthz,readyz,metrics")
    _state["app"] = app
    return True


def instrument_engine(engine: Any) -> None:  # noqa: ANN401
    """DB child spans (statement text + db.system, never bound values) on THIS engine.

    ``SQLAlchemyInstrumentor`` cannot be used on SQLAlchemy 2.1: it declares ``sqlalchemy < 2.1`` (and refuses to instrument), and with the check skipped it still patches
    ``create_async_engine``, which needs ``greenlet`` (not installed: this app has no async engine). Its ``EngineTracer`` is the part that matters (it only registers the
    engine's before/after_cursor_execute and handle_error events, unchanged in 2.1), so it is used directly. A test asserts the spans really appear."""
    if not enabled():
        return
    from opentelemetry.instrumentation.sqlalchemy.engine import EngineTracer
    from opentelemetry.metrics import get_meter

    usage = get_meter("triagepilot").create_up_down_counter("db.client.connections.usage", unit="connections")
    tracer = _state["provider"].get_tracer("opentelemetry.instrumentation.sqlalchemy")
    EngineTracer(tracer, engine, usage)
    _state["engine_instrumented"] = True


def instrument_httpx() -> None:
    if not enabled() or _state["instrumented"]:
        return
    from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

    HTTPXClientInstrumentor().instrument(tracer_provider=_state["provider"])
    _state["instrumented"] = True


def shutdown() -> None:
    provider = _state["provider"]
    app = _state.get("app")
    if provider is None:
        return
    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

        if app is not None:
            FastAPIInstrumentor.uninstrument_app(app)
        if _state.get("engine_instrumented"):
            from opentelemetry.instrumentation.sqlalchemy.engine import EngineTracer

            EngineTracer.remove_all_event_listeners()
            _state["engine_instrumented"] = False
        if _state["instrumented"]:
            from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

            HTTPXClientInstrumentor().uninstrument()
            _state["instrumented"] = False
        provider.force_flush()
        provider.shutdown()
    except Exception:  # noqa: BLE001
        log.warning("otel shutdown problem", exc_info=True)
    _state["provider"] = None
    _state["app"] = None


def annotate_request(tenant_id: str, user_id: str, role: str) -> None:
    """Tag the current server span with who (ids only) so a slow trace can be tied to a tenant. No-op when tracing is off."""
    span = trace.get_current_span()
    if span.is_recording():
        span.set_attribute("tp.tenant_id", tenant_id)
        span.set_attribute("tp.user_id", user_id)
        span.set_attribute("tp.role", role)


@contextmanager
def span(name: str, **attrs: Any):  # noqa: ANN003, ANN201
    """A manual span for background work (investigation runs, report generation, deliveries). Attributes must be ids/enums/numbers only."""
    with _tracer.start_as_current_span(name) as sp:
        for k, v in attrs.items():
            if v is not None:
                sp.set_attribute(f"tp.{k}", v if isinstance(v, str | int | float | bool) else str(v))
        yield sp
