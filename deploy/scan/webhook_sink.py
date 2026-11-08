"""A REAL signed-webhook receiver for the live proofs (lab only; compose profile `proof`). Stdlib only; runs inside the api image.

TriagePilot's webhook notification channel signs every delivery: headers X-TP-Timestamp and X-TP-Signature = "sha256=" + HMAC-SHA256(secret, "<timestamp>.<body>").
This receiver verifies exactly that, keeps what it received (verified or not), and lets the proof script read it back. Nothing is mocked: the proof is that the PRODUCT's
own delivery arrived here with a signature that verifies against the secret the proof created.

  POST /hook      the channel's destination URL (http://webhook-sink:8088/hook): verifies the signature, records the delivery, answers 200 (verified) or 401 (not)
  PUT  /secret    {"secret": "..."}  set/replace the shared secret          (Authorization: Bearer <scan password>)
  GET  /received  the recorded deliveries (newest last)                     (same bearer)
  DELETE /received  forget them                                              (same bearer)
The bearer is the scan accounts' shared password file (SCAN_PASSWORD_FILE, a Docker secret): the receiver is on the internal backend network only.
Replay protection: a timestamp more than 300 s from now is rejected."""
import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOKEN = Path(os.environ.get("SCAN_PASSWORD_FILE", "/run/secrets/scan_password")).read_text().strip()
STATE: dict = {"secret": "", "received": []}
MAX_BODY = 1 << 20


class H(BaseHTTPRequestHandler):
    server_version = "tp-webhook-sink"

    def _reply(self, code: int, body: dict | list) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _authed(self) -> bool:
        ok = hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {TOKEN}")
        if not ok:
            self._reply(401, {"error": "bearer required"})
        return ok

    def _body(self) -> bytes:
        n = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
        return self.rfile.read(n)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/hook":
            return self._reply(404, {"error": "not found"})
        body = self._body()
        ts, sig = self.headers.get("X-TP-Timestamp", ""), self.headers.get("X-TP-Signature", "")
        verified, why = False, ""
        if not STATE["secret"]:
            why = "no secret configured"
        elif not ts.isdigit() or abs(time.time() - int(ts)) > 300:
            why = "timestamp missing or outside 300 s"
        else:
            expect = "sha256=" + hmac.new(STATE["secret"].encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            verified = hmac.compare_digest(expect, sig)
            why = "" if verified else "signature does not match"
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        STATE["received"].append({"at": time.time(), "verified": verified, "why": why, "timestamp": ts, "signature_prefix": sig[:14],
                                  "body_sha256": hashlib.sha256(body).hexdigest(), "body": parsed, "path": self.path,
                                  "event_header": self.headers.get("X-TP-Event", ""), "delivery_header": self.headers.get("X-TP-Delivery", "")})
        self._reply(200 if verified else 401, {"verified": verified, "why": why})

    def do_PUT(self) -> None:  # noqa: N802
        if self.path != "/secret" or not self._authed():
            return None
        try:
            STATE["secret"] = str(json.loads(self._body())["secret"])
        except (ValueError, KeyError):
            return self._reply(400, {"error": "send {\"secret\": \"...\"}"})
        return self._reply(200, {"secret_set": bool(STATE["secret"])})

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            return self._reply(200, {"ok": True})
        if self.path == "/received" and self._authed():
            return self._reply(200, STATE["received"])
        return None

    def do_DELETE(self) -> None:  # noqa: N802
        if self.path == "/received" and self._authed():
            STATE["received"].clear()
            return self._reply(200, {"cleared": True})
        return None

    def log_message(self, fmt: str, *args) -> None:  # noqa: ANN002
        print("webhook-sink:", fmt % args, flush=True)   # never the body or a header: deliveries carry alert content


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8088), H).serve_forever()  # noqa: S104  # nosec B104 - lab receiver, internal backend network only
