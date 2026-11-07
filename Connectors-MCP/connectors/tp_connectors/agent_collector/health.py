"""The collector's health endpoint (stdlib http.server, GET only).

* ``/healthz``  liveness: 200 while every collector thread is running, 503 otherwise;
* ``/readyz``   readiness: 200 when no producer is in error and the API accepts the collector's events (sign-in and permission are fine, delivery is not failing), 503 otherwise;
* ``/status``   the same facts as JSON: per-producer state, last event time, counters, queue depth, last delivery category. Categories only: no URL, header, host path or credential is ever shown.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .runtime import Collector


def serve(collector: Collector, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, doc: object) -> None:
            body = json.dumps(doc, separators=(",", ":")).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                alive = collector.alive()
                self._send(200 if alive else 503, {"alive": alive})
            elif path == "/readyz":
                ready = collector.ready()
                self._send(200 if ready else 503, {"ready": ready})
            elif path == "/status":
                self._send(200, collector.status())
            else:
                self._send(404, {"error": "not found"})

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - no access log: nothing here is worth a line per probe
            return

    server = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, name="health", daemon=True).start()
    return server
