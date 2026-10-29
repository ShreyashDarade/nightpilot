"""Generates the provisioned Grafana dashboards (stdlib only). Re-run after editing; the JSON output is committed.

    python deploy/prod/observability/grafana/build_dashboards.py

Metric names follow the platform<->backend metrics contract documented in the alert rules
(deploy/prod/observability/prometheus/rules/triagepilot.yml).
"""

from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).parent / "dashboards"
DS = {"type": "prometheus", "uid": "prometheus"}
API = 'job="triagepilot-api"'


class Board:
    def __init__(self, uid: str, title: str, tags: list[str]):
        self.uid, self.title, self.tags = uid, title, tags
        self.panels: list[dict] = []
        self.y = 0
        self.x = 0
        self.row_h = 0
        self.next_id = 1

    def row(self, title: str) -> None:
        self._newline()
        self.panels.append({"type": "row", "title": title, "id": self._id(), "collapsed": False,
                            "gridPos": {"h": 1, "w": 24, "x": 0, "y": self.y}, "panels": []})
        self.y += 1

    def panel(self, title: str, targets: list[tuple[str, str]], *, kind: str = "timeseries", unit: str = "short",
              w: int = 12, h: int = 8, desc: str = "", thresholds: list[tuple[str, float | None]] | None = None,
              instant: bool = False) -> None:
        if self.x + w > 24:
            self._newline()
        p = {
            "type": kind, "title": title, "id": self._id(), "datasource": DS, "description": desc,
            "gridPos": {"h": h, "w": w, "x": self.x, "y": self.y},
            "targets": [{"refId": chr(65 + i), "datasource": DS, "expr": e, "legendFormat": lf,
                         **({"instant": True, "format": "table"} if instant else {})} for i, (e, lf) in enumerate(targets)],
            "fieldConfig": {"defaults": {"unit": unit}, "overrides": []},
            "options": {},
        }
        if thresholds:
            p["fieldConfig"]["defaults"]["thresholds"] = {
                "mode": "absolute", "steps": [{"color": c, "value": v} for c, v in thresholds]}
            if kind == "timeseries":
                p["fieldConfig"]["defaults"]["custom"] = {"thresholdsStyle": {"mode": "line"}}
        if kind == "timeseries":
            p["options"] = {"legend": {"displayMode": "table", "placement": "bottom", "calcs": ["lastNotNull", "max"]},
                            "tooltip": {"mode": "multi"}}
        if kind == "stat":
            p["options"] = {"colorMode": "background", "reduceOptions": {"calcs": ["lastNotNull"]}, "textMode": "auto"}
        self.panels.append(p)
        self.x += w
        self.row_h = max(self.row_h, h)

    def _newline(self) -> None:
        if self.x:
            self.y += self.row_h
        self.x, self.row_h = 0, 0

    def _id(self) -> int:
        self.next_id += 1
        return self.next_id

    def json(self) -> dict:
        return {
            "uid": self.uid, "title": self.title, "tags": ["triagepilot", *self.tags], "timezone": "utc",
            "schemaVersion": 39, "version": 1, "editable": False, "refresh": "30s",
            "time": {"from": "now-6h", "to": "now"}, "panels": self.panels,
            "templating": {"list": []}, "annotations": {"list": []},
        }


def api_red() -> Board:
    b = Board("tp-api-red", "TriagePilot / API RED per route", ["api", "slo"])
    b.row("Rate, errors, duration (per route)")
    b.panel("Requests / s by route", [(f'sum by (route) (rate(tp_http_requests_total{{{API}}}[5m]))', "{{route}}")], unit="reqps")
    b.panel("Error ratio (5xx) by route",
            [(f'sum by (route) (rate(tp_http_requests_total{{{API},status=~"5.."}}[5m])) / '
              f'clamp_min(sum by (route) (rate(tp_http_requests_total{{{API}}}[5m])), 1e-9)', "{{route}}")],
            unit="percentunit", thresholds=[("green", None), ("red", 0.02)])
    for q in ("0.5", "0.95", "0.99"):
        b.panel(f"p{int(float(q) * 100)} latency by route",
                [(f'histogram_quantile({q}, sum by (le, route) (rate(tp_http_request_duration_seconds_bucket{{{API}}}[5m])))', "{{route}}")],
                unit="s", w=8, thresholds=[("green", None), ("orange", 0.15), ("red", 0.5)])
    b.row("SLOs (spec 14.1)")
    slo = [
        ("Hot paths p95 (target 150 ms)", 'route=~"/v1/alerts|/v1/overview|/v1/incidents|/v1/cases|/v1/me|/v1/system/health"', 0.15),
        ("Alert detail p95 (SLO 2 s)", 'route="/v1/alerts/{alert_id}",method="GET"', 2),
        ("Kickoff p95 (SLO 300 ms)", 'route="/v1/alerts/{alert_id}/investigations",method="POST"', 0.3),
        ("Hunt p95 (SLO 1 s)", 'route=~"/v1/hunts/run|/v1/hunts/{hunt_id}/execute"', 1),
    ]
    for title, sel, limit in slo:
        b.panel(title, [(f'histogram_quantile(0.95, sum by (le) (rate(tp_http_request_duration_seconds_bucket{{{API},{sel}}}[5m])))', "p95")],
                kind="stat", unit="s", w=6, h=5, thresholds=[("green", None), ("red", limit)])
    b.row("Edge (Caddy) and traces")
    b.panel("Edge requests / s by status", [('sum by (code) (rate(caddy_http_request_duration_seconds_count[5m]))', "{{code}}")], unit="reqps")
    b.panel("Edge p95", [('histogram_quantile(0.95, sum by (le) (rate(caddy_tp_http_request_duration_seconds_bucket[5m])))', "p95")], unit="s")
    b.panel("Span RED by route (OTel spanmetrics)",
            [('sum by (http_route) (rate(traces_span_metrics_calls_total{span_kind="SPAN_KIND_SERVER"}[5m]))', "{{http_route}}")], unit="reqps", w=24)
    return b


def pipeline() -> Board:
    b = Board("tp-pipeline", "TriagePilot / Pipeline: queues, connectors, audit sink", ["pipeline"])
    b.row("Queues")
    b.panel("Investigation run queue depth", [("max(tp_run_queue_depth)", "queued"), ("max(tp_runs_running)", "running"), ("max(tp_run_capacity)", "capacity")], thresholds=[("green", None), ("red", 50)])
    b.panel("DB connections in use per API process (max 20)", [("tp_db_pool_connections_in_use", "{{instance}}")], thresholds=[("green", None), ("red", 18)])
    b.panel("Ingested events / s by result", [("sum by (result) (rate(tp_ingest_events_total[1m]))", "{{result}}")], unit="ops", w=24)
    b.row("Connectors")
    b.panel("Requests refused by rate limits / min", [("sum by (category, scope) (rate(tp_rate_limited_total[5m])) * 60", "{{category}} {{scope}}")], w=12)
    b.panel("Connector lag", [("max by (type) (tp_connector_lag_seconds)", "{{type}}")], unit="s",
            thresholds=[("green", None), ("red", 900)])
    b.row("External audit sink")
    b.panel("Audit sink lag (events not yet shipped)", [("max(tp_audit_sink_lag_events)", "lag")], thresholds=[("green", None), ("red", 1000)])
    b.panel("Since last shipment", [("time() - max(tp_audit_sink_last_shipped_timestamp_seconds)", "age")], unit="s", kind="stat")
    return b


def models() -> Board:
    b = Board("tp-models", "TriagePilot / AI models: latency and cost", ["ai"])
    b.panel("Model call p95 by provider and purpose",
            [("histogram_quantile(0.95, sum by (le, provider, purpose) (rate(tp_model_latency_seconds_bucket[15m])))",
              "{{provider}} {{purpose}}")], unit="s", thresholds=[("green", None), ("red", 75)])
    b.panel("Model calls / min", [("sum by (provider, outcome) (rate(tp_model_calls_total[5m])) * 60", "{{provider}} {{outcome}}")])
    b.panel("Cost per hour (USD, priced models only)", [("sum by (provider, purpose) (rate(tp_model_cost_usd_total[1h])) * 3600", "{{provider}} {{purpose}}")],
            unit="currencyUSD")
    b.panel("Tokens / min", [("sum by (provider, direction) (rate(tp_model_tokens_total[5m])) * 60", "{{provider}} {{direction}}")])
    b.panel("Unmetered hosted calls / h (price unknown)", [("sum by (provider) (increase(tp_model_unmetered_calls_total[1h]))", "{{provider}}")], w=24)
    return b


def data() -> Board:
    b = Board("tp-data", "TriagePilot / Postgres and backups", ["postgres", "backup"])
    b.row("Postgres")
    b.panel("Up", [("pg_up", "pg_up")], kind="stat", w=4, h=5, thresholds=[("red", None), ("green", 1)])
    b.panel("Connections", [("sum by (state) (pg_stat_activity_count)", "{{state}}")], w=10)
    b.panel("Database size", [('pg_database_size_bytes{datname="triagepilot"}', "triagepilot")], unit="bytes", w=10)
    b.panel("Transactions / s", [('rate(pg_stat_database_xact_commit{datname="triagepilot"}[5m])', "commit"),
                                 ('rate(pg_stat_database_xact_rollback{datname="triagepilot"}[5m])', "rollback")], unit="ops")
    b.panel("Cache hit ratio", [('rate(pg_stat_database_blks_hit{datname="triagepilot"}[5m]) / clamp_min(rate(pg_stat_database_blks_hit{datname="triagepilot"}[5m]) + rate(pg_stat_database_blks_read{datname="triagepilot"}[5m]), 1e-9)', "hit")],
            unit="percentunit")
    b.panel("Deadlocks and conflicts", [('increase(pg_stat_database_deadlocks{datname="triagepilot"}[1h])', "deadlocks/h")], w=24, h=6)
    b.row("Backups")
    b.panel("Last run", [("tp_backup_last_run_success", "success")], kind="stat", w=6, h=5, thresholds=[("red", None), ("green", 1)])
    b.panel("Since last success", [("time() - tp_backup_last_success_timestamp_seconds", "age")], kind="stat", unit="s", w=6, h=5,
            thresholds=[("green", None), ("red", 26 * 3600)])
    b.panel("Encrypted size", [("tp_backup_size_bytes", "size")], kind="stat", unit="bytes", w=6, h=5)
    b.panel("Duration", [("tp_backup_duration_seconds", "duration")], kind="stat", unit="s", w=6, h=5)
    b.row("WAL archiving (point-in-time recovery)")
    b.panel("Since last archived WAL segment (RPO bound)", [("pg_stat_archiver_last_archive_age", "age")], kind="stat", unit="s", w=8, h=5,
            thresholds=[("green", None), ("orange", 300), ("red", 1800)])
    b.panel("WAL segments archived / h", [("increase(pg_stat_archiver_archived_count[1h])", "archived")], w=8, h=5)
    b.panel("Archive failures / h", [("increase(pg_stat_archiver_failed_count[1h])", "failed")], w=8, h=5,
            thresholds=[("green", None), ("red", 1)])
    return b


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for board in (api_red(), pipeline(), models(), data()):
        (OUT / f"{board.uid}.json").write_text(json.dumps(board.json(), indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {board.uid}.json ({len(board.panels)} panels)")


if __name__ == "__main__":
    main()
