"""Stand-alone intake consumer: ``python -m triagepilot_api.intake.worker`` (the same image as the API; run N of them next to it, with ``TP_INTAKE_CONSUMERS=0`` on the API).

Same code as the in-process consumer (``intake.IntakeConsumer``); it also sweeps accepted-but-unqueued events (only the sweep leader does, see ``intake.sweep``) and serves
``/metrics`` on ``TP_INTAKE_METRICS_PORT`` (default 9102) for Prometheus. Stops cleanly on SIGINT/SIGTERM after the batch in hand."""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from typing import Any

from triagepilot_api.core.config import get_settings
from triagepilot_api.db.base import init_engine
from triagepilot_api.detection import incident_refresh
from triagepilot_api.intake import async_intake as intake


def healthcheck(max_age_s: int = 60) -> int:
    """Container health check: ``python -m triagepilot_api.intake.worker --healthcheck`` exits 0 when the consumer loop has polled within ``max_age_s`` seconds
    (heartbeat file ``TP_INTAKE_HEARTBEAT_FILE``, default /tmp/tp-intake.heartbeat)."""
    import os
    import time

    path = os.environ.get("TP_INTAKE_HEARTBEAT_FILE", "/tmp/tp-intake.heartbeat")  # noqa: S108 - a heartbeat file, nothing secret
    try:
        with open(path, encoding="utf-8") as fh:
            return 0 if time.time() - int(fh.read().strip() or 0) <= max_age_s else 1
    except (OSError, ValueError):
        return 1


def serve_metrics(host: str, port: int) -> Any:  # noqa: ANN401
    """``GET /metrics`` on a background thread (stdlib server: the worker has no web framework). Same access rule as the API's /metrics. The scrape-time gauges answer for
    THIS process: queue depth, ``tp_intake_consumer_heartbeat_age_seconds`` (the age of this worker's last poll: a stuck consumer's keeps growing), and the
    ``tp_intake_total{result}`` counters (processed / lock_retry / requeued / dead / recovered)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from triagepilot_api.core import metrics

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/metrics":
                self.send_error(404)
                return
            if not metrics.allowed_for(self.client_address[0], self.headers):
                self.send_error(404)  # not 403: the endpoint's existence is not advertised to a peer that may not see it
                return
            body, ctype = metrics.render()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a: Any) -> None:  # noqa: ANN401 - scrapes are not log lines
            return

    server = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, name="intake-metrics", daemon=True).start()
    return server


def main() -> int:
    if "--healthcheck" in sys.argv[1:]:
        return healthcheck()
    os.environ.setdefault("TP_INTAKE_HEARTBEAT_FILE", "/tmp/tp-intake.heartbeat")  # noqa: S108
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    s = get_settings()
    init_engine(s)
    from triagepilot_api.core import profiler

    profiler.start("intake-worker", s)  # TP_PROFILE_HZ > 0 only
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    n = max(1, s.intake_consumers)
    logging.getLogger("triagepilot.intake").info("intake worker started: %s consumer thread(s)", n)
    threads = intake.start_consumers(stop, n)
    metrics_server = serve_metrics(s.intake_metrics_host, s.intake_metrics_port) if s.intake_metrics_port else None
    while not stop.wait(15.0):
        try:
            intake.sweep()
            incident_refresh.sweep_stale()
        except Exception:  # noqa: BLE001
            logging.getLogger("triagepilot.intake").error("intake sweep failed", exc_info=True)
    for t in threads:
        t.join(timeout=30)
    if metrics_server is not None:
        metrics_server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
