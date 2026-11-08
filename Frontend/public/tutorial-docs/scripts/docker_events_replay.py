"""DEVELOPMENT STAND-IN for the Docker socket proxy: serves recorded Docker events on GET /events, the way the daemon (through the proxy) does, so the collector can be tried on a laptop that has no
agent containers. It is NOT part of a deployment: the real collector reads DOCKER_HOST=tcp://docker-socket-proxy:2375.

    python docker_events_replay.py recorded-events.jsonl 2375

Serves the records whose time is >= the `since` the collector asks for (seconds, optionally with a fraction), oldest first, then ends the stream.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

lines = [ln for ln in open(sys.argv[1], encoding="utf-8").read().splitlines() if ln.strip()]


def nano(line: str) -> int:
    e = json.loads(line)
    return int(e.get("timeNano") or int(e["time"]) * 10**9)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        url = urlparse(self.path)
        if url.path != "/events":  # a proxy with every other section off answers 403 to anything else
            self.send_response(403)
            self.end_headers()
            return
        secs, _, frac = parse_qs(url.query).get("since", ["0"])[0].partition(".")
        since = int(secs) * 10**9 + int((frac + "000000000")[:9] or 0)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        for ln in lines:
            if nano(ln) >= since:
                self.wfile.write(ln.encode() + b"\n")

    def log_message(self, *args):  # noqa: ANN002
        pass


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler).serve_forever()
