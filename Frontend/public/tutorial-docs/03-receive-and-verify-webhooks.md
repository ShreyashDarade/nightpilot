# 3. Receive and verify a TriagePilot webhook

TriagePilot can POST to your URL when something happens: a report is ready, an alert needs a page, a **detector finding** matches a notification rule. Anyone who knows your URL can also POST to it, so a receiver must check that a delivery really comes from TriagePilot, that it is not an old one replayed, and that it is not processed twice. This page builds that receiver and runs it against real deliveries.

## What TriagePilot sends

A `POST` with a JSON body and these headers:

| header | meaning |
|---|---|
| `X-TP-Event` | the event name: `test`, `report.ready`, `page.created`, `detection.finding`, ... |
| `X-TP-Delivery` | the **delivery id** (for example `ntf_01M6XA2MJ5C60HDRK7QS8Z6JB5`). It stays the same on every retry of that delivery |
| `X-TP-Timestamp` | Unix time (seconds) when it was signed |
| `X-TP-Signature` | `sha256=` + hex HMAC-SHA256, keyed with the channel's secret, of the string `<X-TP-Timestamp>.<the exact raw body>` |

A finding delivery (`detection.finding`) carries the same signature a second time under `X-TriagePilot-Timestamp` / `X-TriagePilot-Signature`, so a receiver written for either name works. Every body has a `type` (the same as `X-TP-Event`) to switch on. TriagePilot treats any 2xx answer as delivered and **retries** anything else: after 30 s, 2 min, 10 min, 30 min and 2 h; the sixth failure is final. The body never carries raw evidence or a secret: ids, titles, priorities and API paths.

A real `test` delivery, as the receiver below saw it:

```text
X-TP-Event: test
X-TP-Delivery: ntf_01M6XA2MJ5C60HDRK7QS8Z6JB5
X-TP-Timestamp: 1794132496
X-TP-Signature: sha256=33db9f7...

{"created_at":"2026-11-08T10:08:16.965915Z","data":{"message":"Test message for channel 'tutorial receiver', sent by an administrator."},
 "event":"test","id":"ntf_01M6XA2MJ5C60HDRK7QS8Z6JB5","tenant_id":"tnt_acme","type":"test"}
```

## The verifier

[`scripts/webhook_verifier.py`](scripts/webhook_verifier.py) is a complete receiver in the Python standard library. The three checks, in order:

```python
def verify(headers, body: bytes, now=None):
    ts, sig = headers.get("X-TP-Timestamp"), headers.get("X-TP-Signature", "")
    if not ts or not sig.startswith("sha256=") or not ts.isdigit():
        return False, "missing or malformed signature headers"
    expected = hmac.new(SECRET, ts.encode() + b"." + body, hashlib.sha256).hexdigest()   # 1. the signature, over the EXACT raw body
    if not hmac.compare_digest(sig[len("sha256="):], expected):                          #    compared in constant time
        return False, "signature does not match the body"
    if abs((now or time.time()) - int(ts)) > 300:                                         # 2. the timestamp: within 300 seconds
        return False, "timestamp outside the 300 second window"
    return True, "ok"
# 3. idempotency: remember X-TP-Delivery; a delivery id seen before is answered 200 and NOT processed again
```

Start it (the secret comes from the environment, never from the source):

```bash
TP_WEBHOOK_SECRET='...' python webhook_verifier.py 8088
```

Examples below use `uuidgen` for the `Idempotency-Key`. If your system has no `uuidgen`, use `python -c "import uuid;print(uuid.uuid4())"` instead, or any string of your own choosing (1 to 128 characters).

Verify the **raw body bytes** (`self.rfile.read(Content-Length)`), not a parsed-and-reserialized copy: the signature covers the bytes TriagePilot sent. Keep the seen delivery ids in a database (not memory) and drop them after a few hours (longer than the retry horizon).

## Connect TriagePilot to it

Creating a channel is a sensitive act: it needs a **fresh password confirmation** (`X-Reauth-Token`, valid five minutes). Then create the channel, with a secret you generate (`openssl rand -hex 32`) and give to the verifier:

```bash
reauth=$(curl -sS -X POST $TP_URL/v1/auth/reauth -H "Authorization: Bearer $TP_TOKEN" \
  -H "Content-Type: application/json" -d "{\"password\":\"$TP_PASSWORD\"}" | jq -r .data.reauth_token)

curl -sS -X POST $TP_URL/v1/notification-channels \
  -H "Authorization: Bearer $TP_TOKEN" -H "X-Reauth-Token: $reauth" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d "{\"kind\":\"webhook\",\"name\":\"tutorial receiver\",\"events\":[\"report.ready\"],\"enabled\":true,
       \"config\":{\"url\":\"https://hooks.example.com/triagepilot\"},\"secret\":\"$TP_WEBHOOK_SECRET\"}"
```
```json
{"data":{"id":"chn_01M6X9XMSCV9T5SXYSNG73VYFA","kind":"webhook","name":"tutorial receiver","config":{"url":"https://hooks.example.com/triagepilot"},
 "enabled":true,"events":["report.ready"],"has_secret":true,"last_delivery":null,"signing_secret":null}, ...}
```

The secret is never returned again (`has_secret: true`). TriagePilot refuses webhook URLs that point into private networks unless the operator has allowed that host.

Send a test delivery to see the whole path work:

```bash
curl -sS -X POST $TP_URL/v1/notification-channels/$CHANNEL_ID/test -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)"
```
```json
{"data":{"ok":true,"delivery_id":"ntf_01M6XA2MJ5C60HDRK7QS8Z6JB5","status":"delivered","http_status":200,"error_category":null}, ...}
```

and the verifier printed:

```text
ACCEPTED delivery=ntf_01M6XA2MJ5C60HDRK7QS8Z6JB5 event=test type=test keys=['created_at', 'data', 'event', 'id', 'tenant_id', 'type']
```

## What the verifier refuses

The real delivery above was captured and replayed against the running verifier, four ways (plus the retry):

```text
1. the real delivery sent again (same X-TP-Delivery, e.g. a retry): verifier answered HTTP 200   -> DUPLICATE (acknowledged, not processed)
2. the body changed by one character:                                 HTTP 401   -> REJECTED signature does not match the body
3. a correctly signed copy whose timestamp is 400 s old (a replay):   HTTP 401   -> REJECTED timestamp outside the 300 second window
4. no signature headers at all:                                       HTTP 401   -> REJECTED missing or malformed signature headers
5. signed with the wrong secret:                                      HTTP 401   -> REJECTED signature does not match the body
```

A duplicate is answered **200** on purpose: a 4xx or 5xx would make TriagePilot retry it again.

## A finding delivery

A notification rule sends the findings that match it (categories, minimum severity, detectors) to a channel:

```bash
curl -sS -X POST $TP_URL/v1/notification-rules -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"High agent findings\",\"channel_id\":\"$CHANNEL_ID\",\"match\":{\"categories\":[\"ai_agent\"],\"min_severity\":\"high\",\"detector_ids\":[]}}"
```

When an AI agent then called a host that is not on its allow-list, the detector raised a finding and the verifier received (and accepted) it:

```text
ACCEPTED delivery=ntf_01M6XABW1VQ2DAK8Q3G2VPSJ4S event=detection.finding type=detection.finding keys=['finding', 'sent_at', 'tenant_id', 'type']
```
```text
X-TP-Event: detection.finding            X-TP-Delivery: ntf_01M6XABW1VQ2DAK8Q3G2VPSJ4S
X-TP-Timestamp: 1794132802               X-TP-Signature: sha256=80ea7c1...
X-TriagePilot-Timestamp: 1794132802      X-TriagePilot-Signature: sha256=80ea7c1...      (the same signature, second name)
{"type":"detection.finding","tenant_id":"tnt_acme","sent_at":"2026-11-08T10:13:22.861771Z",
 "finding":{"alert_id":"al_01M6XABW148ESMBSZRKABXJMDX","category":"ai_agent","detector_id":"ai_agent.egress","detector_version":"1.0.1",
            "entity":{"kind":"agent","value":"capture-agent"},"attack_ids":["T1041","T1567","T1071"],"evidence_event_ids":["evt_01M6XABW0SAF4ARZM881ADFGH7"], ...}}
```

Fetch the full finding with `GET /v1/findings` (tutorial 5); the webhook body carries ids and the summary, not the raw events.

Next: [4. Set up the agent-telemetry collector](04-set-up-the-agent-collector.md).
