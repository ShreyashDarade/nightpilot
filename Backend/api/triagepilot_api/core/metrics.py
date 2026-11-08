"""Prometheus metrics (``GET /metrics``, internal only): RED per route, run queue depth, connector lag, model latency/cost, audit sink lag,
security counters. A private registry (no default collectors leaking process detail beyond the standard process/gc ones).

Labels are LOW CARDINALITY by design: the route TEMPLATE (``/v1/alerts/{alert_id}``), never the raw path; provider/purpose/source, never
tenant, user, run or alert ids, never anything from a request body. (Per-tenant breakdowns belong in the audit/usage APIs, not in metrics.)
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import threading
import time
from collections.abc import Iterable
from typing import Any

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    GCCollector,
    Histogram,
    PlatformCollector,
    ProcessCollector,
    generate_latest,
)
from prometheus_client.core import GaugeMetricFamily
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from triagepilot_api.core.config import get_settings

# Several API workers (uvicorn --workers N): set PROMETHEUS_MULTIPROC_DIR (an empty directory shared by the workers, cleared at start) BEFORE the process starts. Counters and
# histograms are then aggregated across workers by the multiprocess collector; gauges declare how (livesum/max). Per-process collectors (process/gc) do not apply there.
MULTIPROC = bool(os.environ.get("PROMETHEUS_MULTIPROC_DIR"))
REGISTRY = CollectorRegistry(auto_describe=True)
if not MULTIPROC:
    ProcessCollector(registry=REGISTRY)
    PlatformCollector(registry=REGISTRY)
    GCCollector(registry=REGISTRY)

_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30)

HTTP_REQUESTS = Counter("tp_http_requests_total", "HTTP requests by route template and status (Rate, Errors)", ["method", "route", "status"], registry=REGISTRY)
HTTP_DURATION = Histogram("tp_http_request_duration_seconds", "HTTP request latency by route template (Duration)", ["method", "route"], buckets=_BUCKETS, registry=REGISTRY)
HTTP_INFLIGHT = Gauge("tp_http_requests_in_flight", "Requests currently being served", registry=REGISTRY, multiprocess_mode="livesum")

MODEL_CALLS = Counter("tp_model_calls_total", "Model calls by provider, purpose and outcome", ["provider", "purpose", "outcome"], registry=REGISTRY)
MODEL_LATENCY = Histogram("tp_model_latency_seconds", "Model call latency", ["provider", "purpose"], buckets=(0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 40, 80, 160), registry=REGISTRY)
MODEL_COST = Counter("tp_model_cost_usd_total", "Known model spend in USD (calls with an unknown price are NOT added; see unmetered)", ["provider", "purpose"], registry=REGISTRY)
MODEL_UNMETERED = Counter("tp_model_unmetered_calls_total", "Hosted model calls whose price is unknown", ["provider", "purpose"], registry=REGISTRY)
MODEL_TOKENS = Counter("tp_model_tokens_total", "Reported model tokens", ["provider", "purpose", "direction"], registry=REGISTRY)

INGEST_EVENTS = Counter("tp_ingest_events_total", "Ingested events by source and result", ["source", "result"], registry=REGISTRY)
INTAKE = Counter("tp_intake_total", "Async intake outcomes (processed, retried, dead, recovered, publish_failed, lock_retry, requeued, isolated, skipped)", ["result"], registry=REGISTRY)
INTAKE_WRITE = Histogram("tp_intake_write_seconds", "How long an intake consumer holds a tenant's write turn (first statement to commit): what a concurrent writer of that tenant can wait",
                         buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60), registry=REGISTRY)
_TURN_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30)
INTAKE_TURN_WAIT = Histogram("tp_intake_turn_wait_seconds", "Waiting for a tenant's write turn (this process's mutex, then the database advisory lock), before the work starts. kind: ingest | drain", ["kind"], buckets=_TURN_BUCKETS, registry=REGISTRY)
INTAKE_TURN_CPU = Histogram("tp_intake_turn_cpu_seconds", "CPU time of the consumer THREAD from the start of the turn's work to the end of its commit (not the process: other threads and the database server are not in it). Wall time well above cpu + db = the host or the GIL is the bottleneck", ["kind"], buckets=_TURN_BUCKETS, registry=REGISTRY)
INTAKE_TURN_DB = Histogram("tp_intake_turn_db_seconds", "Time this turn's statements spent in the database driver (statement execution, not the COMMIT)", ["kind"], buckets=_TURN_BUCKETS, registry=REGISTRY)
INTAKE_TURN_COMMIT = Histogram("tp_intake_turn_commit_seconds", "The turn's COMMIT, including the before-commit audit insert (and the chain lock wait with TP_AUDIT_CHAIN_MODE=inline)", ["kind"], buckets=_TURN_BUCKETS, registry=REGISTRY)
INC_BACKLOG = Gauge("tp_incident_refresh_backlog", "Alerts whose incident has not been recomputed yet (dirty marks), as of the last check of the tenant this process drains", registry=REGISTRY)
INC_OLDEST = Gauge("tp_incident_refresh_oldest_age_seconds", "Age of the earliest unrefreshed mark, as of the last check (the lag cap TP_INCIDENT_LAG_CAP_S is the budget)", registry=REGISTRY)
INC_LAG = Histogram("tp_incident_refresh_lag_seconds", "Earliest mark of a refreshed seed to the commit of the refresh that covered it: how stale an incident was allowed to get. lane: immediate (refreshed in its own turn), ordinary (a technique or priority above medium: debounce 2 s), routine (debounce 4 s)",
                    ["lane"], buckets=(0.5, 1, 2, 3, 4, 6, 8, 10, 12, 20, 60), registry=REGISTRY)
for _l in ("immediate", "ordinary", "routine"):
    INC_LAG.labels(_l)
INC_SECONDS = Histogram("tp_incident_refresh_seconds", "How long a drain turn holds the tenant's write turn (the ingest turns are tp_intake_write_seconds)", buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10), registry=REGISTRY)
INC_TOTAL = Counter("tp_incident_refresh_total", "Seeds by outcome of the debounced incident refresh: drained, failed (the drain turn failed and will retry), quarantined (failed repeatedly: stale until the cool-down ends), requeued",
                    ["result"], registry=REGISTRY)
INC_QUARANTINED = Gauge("tp_incident_refresh_quarantined", "Seeds currently quarantined after repeated refresh failures: their incidents are stale (alert: > 0)", registry=REGISTRY)
INC_SEEDS = Counter("tp_incident_refresh_seeds_total", "Touched alerts by path: immediate (priority high or critical: refreshed inside the ingest turn) or deferred (marked and drained later)", ["path"], registry=REGISTRY)
INC_BACKPRESSURE = Counter("tp_incident_refresh_backpressure_total", "Ingest chunks held back to drain first because the oldest mark was past the lag cap (intake slows instead of incidents going stale)", registry=REGISTRY)
INC_HITS = Gauge("tp_incident_refresh_hits_buffered", "Stage hits this process holds for alerts whose incident has not been refreshed yet (bounded by TP_INCIDENT_HITS_PER_PROCESS)", registry=REGISTRY)
INC_HITS_DROPPED = Counter("tp_incident_refresh_hits_dropped_total", "Buffered alerts whose hits were dropped because a bound was reached (their drain reloads the events once)", registry=REGISTRY)
for _p in ("immediate", "deferred"):
    INC_SEEDS.labels(_p)
for _r in ("drained", "failed", "quarantined", "requeued"):
    INC_TOTAL.labels(_r)
CORR_FANOUT = Counter("tp_correlation_fanout_capped_total", "Hub entities (held by more alerts than TP_CORRELATION_FANOUT_CAP inside their rule window) met while correlating, once per hub per batch",
                      ["entity_type"], registry=REGISTRY)
CORR_SIZE = Counter("tp_correlation_size_capped_total", "Links refused because they would grow a component past the size cap (soft: routine alerts past 50; hard: any alert past 1000). A pair already refused for the same components and caps is skipped before the rules run, so this counts the FIRST refusal of a pair (and again after either component changes), not every chunk that meets it",
                    ["reason"], registry=REGISTRY)
for _t in ("host", "user", "ip"):
    CORR_FANOUT.labels(_t)  # visible at zero from the first scrape
for _r in ("soft", "hard"):
    CORR_SIZE.labels(_r)
ENTITY_OVERFLOW = Counter("tp_alert_entity_overflow_total", "Entity occurrences refused because the alert already held its maximum of 64 distinct entities, by entity kind", ["kind"], registry=REGISTRY)
INTAKE_CHUNK = Gauge("tp_intake_write_chunk", "Events per write transaction the intake consumer currently uses (adaptive: shrinks while write turns run long, never below the floor)", registry=REGISTRY)
CORR_REFETCH = Counter("tp_correlation_index_refetch_total", "Correlation entity lookups that needed more than the first capped read to decide a hub or complete the candidates, by entity kind", ["kind"], registry=REGISTRY)
CORR_POSTING_ROWS = Counter("tp_correlation_posting_rows_total", "Entity posting rows read by correlation (the old way read the tenant's 5000 most recent alerts per write chunk)", registry=REGISTRY)
CORR_HUB_PROBE = Counter("tp_correlation_hub_probe_total", "Host / user / IP keys of a correlation chunk, by how their hub question was answered: hub = by one bounded count (no holder rows read), rows = by reading the holders", ["result"], registry=REGISTRY)
for _r in ("hub", "rows"):
    CORR_HUB_PROBE.labels(_r)
CORR_FACTS = Counter("tp_correlation_facts_total", "Correlation candidate facts, by result: hit = served from the per-process cache (version checked in the database), parsed = read and parsed from the alert row", ["result"], registry=REGISTRY)
for _r in ("hit", "parsed"):
    CORR_FACTS.labels(_r)
CORR_FACTS_ENTRIES = Gauge("tp_correlation_facts_cache_entries", "Alerts whose parsed correlation facts this process holds (bounded by TP_CORRELATION_FACTS_CACHE_SIZE)", registry=REGISTRY)
CORR_FACTS_ELEMENTS = Gauge("tp_correlation_facts_cache_elements", "Total set members (entities, techniques) plus one per alert held by the facts cache: its memory, at about 7 KB per 70 members (bounded by TP_CORRELATION_FACTS_CACHE_ELEMENTS)", registry=REGISTRY)
RATE_LIMITED = Counter("tp_rate_limited_total", "Requests refused by a rate limit", ["category", "scope"], registry=REGISTRY)
CSP_REPORTS = Counter("tp_csp_reports_total", "CSP violation reports received. result: the violated directive (a known name or other), dropped (over the API-wide budget) or unreadable", ["result"], registry=REGISTRY)
RATE_LIMIT_FALLBACK = Counter("tp_rate_limit_fallback_total", "Rate-limit decisions made from this process's own counters because Redis failed (the effective limit is then per process)", registry=REGISTRY)
RATE_LIMIT_IN_FALLBACK = Gauge("tp_rate_limit_in_fallback", "1 while the shared Redis limiter is failing and the in-process counters are used, else 0", registry=REGISTRY)
AUTH_EVENTS = Counter("tp_auth_events_total", "Sign-in related events", ["method", "result"], registry=REGISTRY)
OUTBOUND_BLOCKED = Counter("tp_outbound_blocked_total", "Outbound destinations refused by the SSRF guard", ["reason"], registry=REGISTRY)
NOTIFICATIONS = Counter("tp_notifications_total", "Notification deliveries by channel kind and result", ["kind", "result"], registry=REGISTRY)

INFLIGHT_WAIT = Histogram("tp_http_inflight_wait_seconds", "How long a request waited for one of the process's in-flight slots (pool: console | ingest); over TP_INFLIGHT_WAIT_S it is answered 503. A slot is held for a request's whole life, so waits here mean requests are living long (database waits, lock queues), not that the CPU is busy", ["pool"], buckets=(0.001, 0.01, 0.05, 0.25, 1, 2, 5), registry=REGISTRY)
INFLIGHT_LIMIT = Gauge("tp_http_inflight_limit", "The adaptive concurrency limit of the pool right now (console | ingest | internal); at its floor for long means the process cannot keep up", ["pool"], registry=REGISTRY, multiprocess_mode="livemin")
INFLIGHT_QUEUE = Gauge("tp_http_inflight_queue_depth", "Requests waiting for an in-flight slot (as of the last request that finished)", ["pool"], registry=REGISTRY, multiprocess_mode="livesum")
SHED = Counter("tp_http_shed_total", "Requests refused with 503 by admission control. reason: queue_full (the queue ahead already implies a wait beyond the budget: refused at the door) | wait_cap (no slot within the cap) | tier2_busy | tier2_overload (a deferrable request refused first)", ["pool", "tier", "reason"], registry=REGISTRY)
INFLIGHT_USED = Gauge("tp_http_inflight_slots_used", "In-flight slots in use right now (pool: console | ingest); the budgets are TP_MAX_INFLIGHT (default the DB pool size) split a third to ingest", ["pool"], registry=REGISTRY, multiprocess_mode="livesum")
AUDIT_CHAIN_PENDING = Gauge("tp_audit_chain_pending_events", "Audit events stored but not yet linked into the hash chain (the unchained tail, summed over tenants, as the chainer last saw it)", registry=REGISTRY, multiprocess_mode="max")
AUDIT_CHAIN_LAG = Gauge("tp_audit_chain_lag_seconds", "Age of the oldest audit event that is not yet in the hash chain (max across tenants): how long an event can be altered undetected by a database owner. 0 = nothing pending", registry=REGISTRY, multiprocess_mode="max")
AUDIT_CHAIN_LAST_RUN = Gauge("tp_audit_chain_last_run_timestamp_seconds", "Unix time of the last completed chainer pass (any process): a stalled chainer stops moving this", registry=REGISTRY, multiprocess_mode="max")
AUDIT_CHAIN_SECONDS = Histogram("tp_audit_chain_batch_seconds", "One chainer transaction (lock the head, link up to a batch of events, commit)", buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5), registry=REGISTRY)
AUDIT_CHAIN_STALE_MARKERS = Counter("tp_audit_chain_stale_markers_dropped_total", "Pending markers the chainer dropped because their event was already in the chain (it never writes such a marker itself: a replayed or forged one is a forensic signal)", registry=REGISTRY)
AUDIT_CHAIN_LINKED = Counter("tp_audit_chain_linked_total", "Audit events linked into the hash chain", registry=REGISTRY)
AUDIT_SINK_LAG = Gauge("tp_audit_sink_lag_events", "Audit events written but not yet shipped to the external sink (max across tenants)", registry=REGISTRY, multiprocess_mode="max")
AUDIT_SINK_LAST_SHIPPED = Gauge("tp_audit_sink_last_shipped_timestamp_seconds", "Unix time of the last successful audit shipment (0 = never)", registry=REGISTRY, multiprocess_mode="max")

_snap_cache: tuple[float, dict[str, list]] | None = None
_lag_lock = threading.Lock()
LAG_TTL_S = 15.0


def connector_snapshot() -> dict[str, list]:
    """``lag``: (connector type, seconds since its newest event); ``up``: (connector id, type, 1/0). Per tenant session (RLS), bounded to 500 tenants, cached 15 s.
    ``up`` is 1 for a running, non-failing connector and 0 for failing or paused ones (what an alert rule wants: ``tp_connector_up == 0``)."""
    global _snap_cache
    with _lag_lock:
        if _snap_cache and _snap_cache[0] > time.monotonic():
            return _snap_cache[1]
    lag: dict[str, float] = {}
    up: list[tuple[str, str, int]] = []
    try:
        from sqlalchemy import func, select

        from triagepilot.telemetry import utcnow
        from triagepilot_api.db.base import system_session, tenant_session
        from triagepilot_api.db.models import ConnectorRow, RawEventRow, TenantRow

        with system_session() as sdb:
            tenants = list(sdb.execute(select(TenantRow.id).where(TenantRow.status == "active").limit(500)).scalars())
        now = utcnow()
        for tid in tenants:
            with tenant_session(tid, read_only=True) as db:
                rows = list(db.execute(select(ConnectorRow.id, ConnectorRow.type, ConnectorRow.paused, ConnectorRow.health).where(ConnectorRow.tenant_id == tid)))
                for cid, ctype, paused, health in rows:
                    up.append((cid, ctype, 0 if paused or (health or {}).get("status") == "failing" else 1))
                for t in {ctype for _cid, ctype, paused, _h in rows if not paused}:
                    last = db.execute(select(func.max(RawEventRow.received_at)).where(RawEventRow.tenant_id == tid, RawEventRow.source == t)).scalar_one()
                    if last is not None:
                        lag[t] = max(lag.get(t, 0.0), (now - last).total_seconds())
    except Exception:  # noqa: BLE001 - a scrape must never fail because the DB hiccuped
        return _snap_cache[1] if _snap_cache else {"lag": [], "up": []}
    snap = {"lag": sorted(lag.items()), "up": sorted(up)}
    with _lag_lock:
        _snap_cache = (time.monotonic() + LAG_TTL_S, snap)
    return snap


def connector_lag_seconds() -> list[tuple[str, float]]:
    return connector_snapshot()["lag"]


class AppCollector:
    """Gauges computed at scrape time (queue depth, DB pool, connector lag): always current, no background updater to go stale."""

    def collect(self) -> Iterable:
        from triagepilot_api.investigations import runs

        stats = runs.executor_stats()
        for name, doc, value in (("tp_run_queue_depth", "Investigation runs waiting for a worker slot", stats["queued"]),
                                 ("tp_runs_running", "Investigation runs executing now", stats["running"]),
                                 ("tp_run_capacity", "Configured concurrent investigation runs", stats["capacity"])):
            g = GaugeMetricFamily(name, doc)
            g.add_metric([], float(value))
            yield g
        try:
            from triagepilot_api.intake import async_intake as intake

            g = GaugeMetricFamily("tp_intake_queue_depth", "Ingest messages published and not yet processed (the intake queue's backlog; read from the queue's background probe, never a broker round trip at scrape time)")
            depth = intake.queue_depth()
            if depth is not None:
                g.add_metric([], float(depth))
                yield g

            age = intake.heartbeat_age_s()
            if age is not None:
                h = GaugeMetricFamily("tp_intake_consumer_heartbeat_age_seconds", "Seconds since an intake consumer of this process last polled the queue")
                h.add_metric([], age)
                yield h
        except Exception:  # noqa: BLE001
            pass
        try:
            from triagepilot_api.db.base import get_engine

            pool = get_engine().pool
            if hasattr(pool, "checkedout"):
                g = GaugeMetricFamily("tp_db_pool_connections_in_use", "Database connections checked out")
                g.add_metric([], float(pool.checkedout()))
                yield g
        except Exception:  # noqa: BLE001
            pass
        snap = connector_snapshot()
        lag = GaugeMetricFamily("tp_connector_lag_seconds", "Seconds since the newest event from a connector type (max across tenants)", labels=["type"])
        for t, v in snap["lag"]:
            lag.add_metric([t], v)
        yield lag
        upm = GaugeMetricFamily("tp_connector_up", "1 when a connector is running and not failing, 0 when it is failing or paused", labels=["connector_id", "type"])
        for cid, ctype, v in snap["up"]:
            upm.add_metric([cid, ctype], float(v))
        yield upm


REGISTRY.register(AppCollector())  # type: ignore[arg-type]


def render() -> tuple[bytes, str]:
    if MULTIPROC:
        from prometheus_client import multiprocess

        reg = CollectorRegistry()
        multiprocess.MultiProcessCollector(reg)  # sums counters/histograms over every worker's files
        reg.register(AppCollector())  # type: ignore[arg-type]  # scrape-time gauges come from the worker that answers (queue depth is that worker's)
        return generate_latest(reg), CONTENT_TYPE_LATEST
    return generate_latest(REGISTRY), CONTENT_TYPE_LATEST


def reset_for_tests() -> None:
    global _snap_cache
    with _lag_lock:
        _snap_cache = None


# ------------------------------------------------------------------ access control for /metrics


_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7")]


def _internal_peer(request: Request) -> bool:
    return internal_address(request.client.host if request.client else "")


def internal_address(peer: str) -> bool:
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return get_settings().env != "prod"  # an in-process test client has no IP; never trust a non-IP peer in prod
    return any(ip in n for n in _INTERNAL)  # explicit ranges (Python's is_private also covers documentation ranges)


def allowed(request: Request) -> bool:
    return allowed_for(request.client.host if request.client else "", request.headers)


def allowed_for(peer: str, headers: Any) -> bool:  # noqa: ANN401 - any case-insensitive mapping (Starlette or http.server headers)
    """Internal network only: a configured bearer token, else a private/loopback peer that did NOT arrive through the public proxy
    (public traffic always carries X-Forwarded-For)."""
    token = get_settings().metrics_token
    if token:
        auth = headers.get("authorization", "") or ""
        return auth.lower().startswith("bearer ") and hmac.compare_digest(auth.split(" ", 1)[1].strip(), token)
    return internal_address(peer) and headers.get("x-forwarded-for") is None and headers.get("x-forwarded-host") is None


# ------------------------------------------------------------------ RED middleware


def route_template(scope: Scope) -> str:
    """The matched route as a template, WITH its prefix (``/v1/alerts/{alert_id}``). FastAPI keeps included routers' prefixes out of
    ``route.path``, so the prefix is recovered from the request path: path = prefix + route path filled with the path params."""
    route = scope.get("route")
    fmt = getattr(route, "path_format", None) or getattr(route, "path", None)
    if not fmt:
        return "unmatched"
    try:
        filled = fmt.format(**{k: v for k, v in (scope.get("path_params") or {}).items()})
    except (KeyError, IndexError, ValueError):
        return fmt
    path = scope.get("path", "")
    return path[: len(path) - len(filled)] + fmt if path.endswith(filled) else fmt


class MetricsMiddleware:
    """Counts and times every HTTP request by ROUTE TEMPLATE. The template is only known after routing, so it is read after the app ran."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in ("/metrics", "/healthz", "/readyz"):
            await self.app(scope, receive, send)
            return
        status = {"code": 500}
        t0 = time.perf_counter()
        HTTP_INFLIGHT.inc()

        async def tracking_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        finally:
            HTTP_INFLIGHT.dec()
            template = route_template(scope)  # raw paths would explode the label space (ids, scanners)
            method = scope["method"] if scope["method"] in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD") else "OTHER"
            HTTP_REQUESTS.labels(method, template, str(status["code"])).inc()
            HTTP_DURATION.labels(method, template).observe(time.perf_counter() - t0)
