# 3. Receive and verify a TriagePilot webhook

TriagePilot can POST to your URL when something happens: a report is ready, an alert needs a page, a **detector finding** matches a notification rule. Anyone who knows your URL can also POST to it, so a receiver must check that a delivery really comes from TriagePilot, that it is not an old one replayed, and that it is not processed twice. This page builds that receiver and runs it against real deliveries.

## What TriagePilot sends

A `POST` with a JSON body and these headers:

| header | meaning |
|---|---|
| `X-TP-Event` | the event name: `test`, `report.ready`, `page.created`, `detection.finding`, ... |
| `X-TP-Delivery` | the **delivery id** (for example `ntf_01M6Y7484ADX2S8TR9JX04WFMT`). It stays the same on every retry of that delivery |
| `X-TP-Timestamp` | Unix time (seconds) when it was signed |
| `X-TP-Signature` | `sha256=` + hex HMAC-SHA256, keyed with the channel's secret, of the string `<X-TP-Timestamp>.<the exact raw body>` |

A finding delivery (`detection.finding`) carries the same signature a second time under `X-TriagePilot-Timestamp` / `X-TriagePilot-Signature`, so a receiver written for either name works. Every body has a `type` (the same as `X-TP-Event`) to switch on. TriagePilot treats any 2xx answer as delivered and **retries** anything else: after 30 s, 2 min, 10 min, 30 min and 2 h; the sixth failure is final. The body never carries raw evidence or a secret: ids, titles, priorities and API paths.

The deliveries on this page are real. They were captured on the lab stack of the release build by its webhook sink (a receiver on the lab's internal network, `http://webhook-sink:8088/hook`) while a notification channel and rule on the lab tenant `tnt_scan_a` fired. The sink checks the signature the way the verifier below does (HMAC-SHA256 over `<timestamp>.<raw body>`, 300 seconds) and records the event, delivery id, timestamp, the start of the signature (the rest is cut on purpose), the sha256 of the raw body, and the body parsed as JSON (so the bodies below are re-serialised, not the byte-exact bytes TriagePilot sent: the sha256 stands for those). It does not record the `X-TriagePilot-*` headers described below, so the captures do not show them.

A real `test` delivery, as that receiver saw it:

```text
X-TP-Event: test
X-TP-Delivery: ntf_01M6Y7484ADX2S8TR9JX04WFMT
X-TP-Timestamp: 1794162958
X-TP-Signature: sha256=56e56df...
(sha256 of the raw body: 8c9134bf746148ee...)

{"created_at":"2026-11-08T18:35:58.474126Z","data":{"message":"Test message for channel 'proof-sink-1794162957', sent by an administrator."},
 "event":"test","id":"ntf_01M6Y7484ADX2S8TR9JX04WFMT","tenant_id":"tnt_scan_a","type":"test"}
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

The real answer of the re-authentication (the token is redacted; it is valid five minutes) and of the create. For this page the channel was created on the lab's throwaway tenant `tnt_scan_c`, pointing at the lab's sink, and switched **off** (`"enabled": false`) so that nothing was sent to the sink from it; use `"enabled": true` and your own URL:

```json
{"data":{"reauth_token":"<redacted>","expires_at":"2026-11-08T18:44:26Z"},"meta":{"request_id":"req_01M6Y7AJSKY4EKF4F5BRX6KSVP","next_cursor":null}}
{"data":{"id":"chn_01M6Y7AKK2MEHX59BCVDD79J0M","kind":"webhook","name":"tutorial receiver","config":{"url":"http://webhook-sink:8088/hook"},"enabled":false,"events":["report.ready"],"has_secret":true,"last_delivery":null,"created_at":"2026-11-08T18:39:26.830842Z","updated_at":"2026-11-08T18:39:26.830842Z","signing_secret":null},"meta":{"request_id":"req_01M6Y7AKJGM62DN6FQKFN34P06","next_cursor":null}}
```

The secret is never returned again (`has_secret: true`). TriagePilot refuses webhook URLs that point into private networks unless the operator has allowed that host.

Send a test delivery to see the whole path work:

```bash
curl -sS -X POST $TP_URL/v1/notification-channels/$CHANNEL_ID/test -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)"
```
```json
{"ok": true, "status": "delivered", "http_status": 200}
```

That is the answer of the product's test endpoint for the lab's sink channel (`chn_01M6Y7474SZ18CDXJ3YWC61H0J`, on `tnt_scan_a`); the delivery it sent is the `test` delivery shown above (`ntf_01M6Y7484ADX2S8TR9JX04WFMT`), and the sink answered it `200`, verdict ACCEPTED.

## What the verifier refuses

These refusals were run on a development stack: the real delivery was captured and replayed against the running verifier, four ways (plus the retry). They were **NOT re-run on the release stack** (the lab's sink was not asked to receive a duplicate or tampered delivery, so there are no release-stack answers to quote); the rules they show are the verifier's, and you can run them against your own receiver:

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

The real answer (made on `tnt_scan_c` for the channel above, with `"enabled": false` added so that nothing fired):

```json
{"data":{"id":"nrl_01M6Y7ATGY4T6N205YJAP0S1DQ","name":"High agent findings","match":{"categories":["ai_agent"],"min_severity":"high","detector_ids":[]},"channel_id":"chn_01M6Y7AKK2MEHX59BCVDD79J0M","channel_kind":"webhook","enabled":false,"last_fired_at":null,"created_at":"2026-11-08T18:39:33.918464Z"},"meta":{"request_id":"req_01M6Y7ATG8ES9MCJB9CJ7R1Q61","next_cursor":null}}
```

When a registered AI agent then did something its policy does not allow, the detector raised a finding and the sink received (and accepted) it. This is the real delivery from the lab's own rule on `tnt_scan_a`, for a critical finding raised by the lab's agent-decoy proof stage (the `ai_agent.sandbox_spawn` detector; the agent is a lab proof agent):

```text
X-TP-Event: detection.finding
X-TP-Delivery: ntf_01M6Y74QQKBXXZ5M533REM7TC6
X-TP-Timestamp: 1794162981
X-TP-Signature: sha256=f3916ad...
(sha256 of the raw body: 99c3737ebe7e0309...; the sink answered 200, verdict ACCEPTED)

{"finding":{"alert_id":"al_01M6Y74P2EG89188C9313CY9C4","attack_ids":["T1610","T1611","T1059","T1053"],"category":"ai_agent","created_at":"2026-11-08T18:36:12.106222Z",
            "detector_id":"ai_agent.sandbox_spawn","detector_version":"1.0.1","entity":{"kind":"agent","value":"proof-decoy-agent-1794162966"},
            "evidence_event_ids":["evt_01M6Y74N5X3A8XJT2FQ0ERQP49"],
            "explanation":"The registered agent proof-decoy-agent-1794162966 performed 'container_create'. Starting a container, VM, shell or scheduled task lets work run outside the sandbox the agent was given, and it is not on the agent's allowed list.",
            "id":"fnd_01M6Y74P2J16Y1YKF7YJN5B547","proposed_action_id":null,"severity":"high",
            "threshold":{"limit":1,"name":"presence","observed":1,"unit":"spawns outside the sandbox"},
            "title":"Agent proof-decoy-agent-1794162966 performed 'container_create'"},
 "sent_at":"2026-11-08T18:36:21.226860Z","tenant_id":"tnt_scan_a","type":"detection.finding"}
```

The body is shown as the sink recorded it (parsed JSON, keys sorted), not byte for byte, and the sink does not record the `X-TriagePilot-Timestamp` / `X-TriagePilot-Signature` headers, so the second signature header described above is not shown in this capture.

Fetch the full finding with `GET /v1/findings` (tutorial 5); the webhook body carries ids and the summary, not the raw events.

Next: [4. Set up the agent-telemetry collector](04-set-up-the-agent-collector.md).
