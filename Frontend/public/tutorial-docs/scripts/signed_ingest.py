"""Send events to TriagePilot with a signed request (Python standard library only).

    TP_URL=https://triagepilot.example TP_TOKEN=... TP_SIGNING_SECRET=... python signed_ingest.py events.json

events.json is the request body: {"source": "agent", "events": [ ... ]}
"""
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

url, token, secret = os.environ["TP_URL"].rstrip("/"), os.environ["TP_TOKEN"], os.environ["TP_SIGNING_SECRET"]
body = open(sys.argv[1], "rb").read()  # sign the EXACT bytes that are sent: do not re-serialize the JSON after signing
timestamp = str(int(time.time()))
signature = "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
request = urllib.request.Request(
    f"{url}/v1/ingest/events", data=body, method="POST",
    headers={"Authorization": f"Bearer {token}", "Idempotency-Key": str(uuid.uuid4()), "Content-Type": "application/json",
             "X-TP-Timestamp": timestamp, "X-TP-Signature": signature})
try:
    with urllib.request.urlopen(request, timeout=30) as response:
        print(response.status, json.dumps(json.load(response)["data"]))
except urllib.error.HTTPError as err:  # 401 (signature), 413, 422, 429 and 503 carry the error envelope
    print(err.code, json.dumps(json.load(err)["error"]), "Retry-After:", err.headers.get("Retry-After"))
    sys.exit(1)
