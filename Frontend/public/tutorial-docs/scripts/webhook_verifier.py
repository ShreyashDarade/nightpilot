"""A TriagePilot webhook receiver that VERIFIES every delivery (Python standard library only).

    TP_WEBHOOK_SECRET=... python webhook_verifier.py 8088

What it checks, in this order (all three are needed):
  1. the signature: X-TP-Signature = "sha256=" + HMAC-SHA256(secret, X-TP-Timestamp + "." + the exact raw body), compared in constant time;
  2. the timestamp: X-TP-Timestamp (unix seconds) is within 300 seconds of now, so a captured delivery cannot be replayed later;
  3. idempotency: X-TP-Delivery is the delivery's id and does not change when TriagePilot retries; a delivery id seen before is acknowledged (200) and NOT processed again.
It answers 200 for a delivery it accepts or already had, 401 for a bad signature or timestamp. TriagePilot retries a non-2xx answer (30 s, 2 min, 10 min, 30 min, 2 h).
"""
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ["TP_WEBHOOK_SECRET"].encode()
WINDOW_S = 300
seen: dict[str, float] = {}  # delivery id -> when; keep it in a database in production, and expire entries after the retry horizon (3 hours)
lock = threading.Lock()


def verify(headers, body: bytes, now: float | None = None) -> tuple[bool, str]:
    """(accepted, reason). ``headers`` is any mapping with case-insensitive get (http.server's is)."""
    ts, sig = headers.get("X-TP-Timestamp"), headers.get("X-TP-Signature", "")
    if not ts or not sig.startswith("sha256=") or not ts.isdigit():
        return False, "missing or malformed signature headers"
    expected = hmac.new(SECRET, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig[len("sha256="):], expected):
        return False, "signature does not match the body"
    if abs((now if now is not None else time.time()) - int(ts)) > WINDOW_S:
        return False, "timestamp outside the 300 second window"
    return True, "ok"


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        ok, reason = verify(self.headers, body)
        delivery = self.headers.get("X-TP-Delivery", "")
        if os.environ.get("TP_WEBHOOK_DUMP"):  # debugging aid: keep every delivery (headers and exact body) so it can be replayed against this verifier
            with open(os.environ["TP_WEBHOOK_DUMP"], "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"headers": dict(self.headers), "body": body.decode("utf-8")}) + "\n")
        if not ok:
            print(f"REJECTED {reason} (delivery {delivery or '-'})", flush=True)
            self.send_response(401)
            self.end_headers()
            return
        with lock:
            duplicate = delivery in seen
            seen[delivery] = time.time()
        event = json.loads(body)
        print(f"{'DUPLICATE (acknowledged, not processed)' if duplicate else 'ACCEPTED'} delivery={delivery} event={self.headers.get('X-TP-Event')} type={event.get('type')} keys={sorted(event)}", flush=True)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):  # noqa: ANN002
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 8088), Handler).serve_forever()
