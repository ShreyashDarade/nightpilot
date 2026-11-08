# 2. Send events to TriagePilot (and sign them)

`POST /v1/ingest/events` takes a batch of events from one **source** and stores them; TriagePilot normalizes them, scores them and runs the detectors. You need a token of an account that holds the `ingest:write` permission (tutorial 1; for a program, use a service account: tutorial 4).

```bash
export TP_URL=https://triagepilot.example.com
export TP_TOKEN=...            # from tutorial 1
```

Examples below use `uuidgen` for the `Idempotency-Key`. If your system has no `uuidgen`, use `python -c "import uuid;print(uuid.uuid4())"` instead, or any string of your own choosing (1 to 128 characters).

## The request

The body is `{"source": "<source>", "events": [ <event>, ... ]}` (1 to 500 events; the whole body at most 8 MiB, a bigger one is refused with `413 PAYLOAD_TOO_LARGE`). Supported sources: `agent`, `cloudtrail`, `elastic`, `falco`, `k8s_audit`, `log_pipeline`, `proxy`, `wazuh`, `winlog`. Each event is the **raw record of that source**, unchanged (a Docker event for `agent`, a Wazuh alert document for `wazuh`, a Windows event for `winlog`); TriagePilot does the mapping.

The examples use two real Docker events recorded from a running stack, in `ingest.json`:

```bash
curl -sS -i -X POST $TP_URL/v1/ingest/events \
  -H "Authorization: Bearer $TP_TOKEN" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  --data-binary @ingest.json
```

```text
HTTP/1.1 200 OK
x-request-id: req_01M6X9VG9J00YD5DV0PD1RC876

{"data":{"accepted":2,"duplicates":0,"rejected":[],"schema_version":"1.0.0","queued":false},"meta":{"request_id":"req_01M6X9VG9J00YD5DV0PD1RC876","next_cursor":null}}
```

Use `--data-binary @file` (not `-d`, which strips newlines): the signature in the next section is computed over the **exact bytes** you send.

### Reading the answer

| field | meaning |
|---|---|
| `accepted` | events stored now |
| `duplicates` | events whose bytes TriagePilot already has (re-sending a batch is safe) |
| `rejected` | events refused one by one: `[{"index": 0, "code": "MISSING_REQUIRED_FIELD", "message": "the event time is missing"}]`; the rest of the batch is stored |
| `queued` | `true` when the deployment accepts first and normalizes afterwards (production default): the answer is then **HTTP 202** and "accepted" means stored and queued; alerts follow within seconds |

Send the same events again and they are duplicates, not new events:

```json
{"data":{"accepted":0,"duplicates":2,"rejected":[],"schema_version":"1.0.0","queued":false},"meta":{"request_id":"req_01M6X9VGMHJ5T8NAAVDSCJC8Q7","next_cursor":null}}
```

An event TriagePilot cannot use is reported, not fatal:

```bash
curl -sS -X POST $TP_URL/v1/ingest/events -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" -d '{"source":"agent","events":[{"hello":"world"}]}'
```
```json
{"data":{"accepted":0,"duplicates":0,"rejected":[{"index":0,"code":"MISSING_REQUIRED_FIELD","message":"the event time is missing"}],"schema_version":"1.0.0","queued":false},"meta":{"request_id":"req_01M6X9VGTD903QH4GHZ864B1XX","next_cursor":null}}
```

Errors of the whole request use the usual envelope (tutorial 1): an unknown source is a 422 that lists the supported ones; an empty `events` list is a 422 (`events must not be empty`); `429` and `503` carry `Retry-After`: wait, then resend the **same batch with the same `Idempotency-Key`**.

```json
{"error":{"code":"VALIDATION_ERROR","message":"unsupported source 'nosuchsource'","details":[{"supported":["agent","cloudtrail","elastic","falco","k8s_audit","log_pipeline","proxy","wazuh","winlog"]}]},"meta":{"request_id":"req_01M6X9VH0XGFHMYMRNNVH4VBS0"}}
```

## Signed ingest

A leaked token alone should not let anyone inject events. An administrator can make TriagePilot require a **signature** for a source by storing a signing secret on a `webhook` connector (the optional `config.sources` limits it to the sources it covers):

```bash
curl -sS -X POST $TP_URL/v1/connectors -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d "{\"type\":\"webhook\",\"name\":\"signed pushes\",\"config\":{\"sources\":[\"agent\"]},\"secret\":\"$TP_SIGNING_SECRET\"}"
```

From then on an unsigned push for that source is refused:

```json
{"error":{"code":"AUTHENTICATION_REQUIRED","message":"this source requires a signed request: X-TP-Timestamp and X-TP-Signature are missing","details":[]},"meta":{"request_id":"req_01M6X9W5KEK3FWHDAT4N1Q6VKA"}}
```

### The recipe

Two headers on top of the bearer token:

* `X-TP-Timestamp`: the current Unix time in seconds;
* `X-TP-Signature`: `sha256=` followed by the hex **HMAC-SHA256**, keyed with the secret, of the string `<timestamp>.<raw request body>`.

The timestamp must be within **300 seconds** of the server's clock, so a captured request cannot be replayed later. (The secret may be rotated by storing a second one: any match is accepted.)

In a shell (OpenSSL). Sign the exact bytes that curl sends: writing `"$(cat ingest.json)"` instead would drop the file's trailing newline (every editor saves one), the signature would be over different bytes than the request body, and the API would answer 401.

```bash
ts=$(date +%s)
sig=$( { printf '%s.' "$ts"; cat ingest.json; } | openssl dgst -sha256 -hmac "$TP_SIGNING_SECRET" -hex | sed 's/^.* //')
curl -sS -X POST $TP_URL/v1/ingest/events \
  -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" -H "Content-Type: application/json" \
  -H "X-TP-Timestamp: $ts" -H "X-TP-Signature: sha256=$sig" --data-binary @ingest.json
```
```json
{"data":{"accepted":2,"duplicates":0,"rejected":[],"schema_version":"1.0.0","queued":false},"meta":{"request_id":"req_01M6X9W83XSFMSTVRQP6W56WGR","next_cursor":null}}
```

In Python (standard library only; [`scripts/signed_ingest.py`](scripts/signed_ingest.py)):

```python
body = open("ingest.json", "rb").read()              # sign the EXACT bytes that are sent
timestamp = str(int(time.time()))
signature = "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
# send body with headers X-TP-Timestamp: timestamp, X-TP-Signature: signature
```
```text
$ TP_URL=... TP_TOKEN=... TP_SIGNING_SECRET=... python signed_ingest.py ingest3.json
200 {"accepted": 2, "duplicates": 0, "rejected": [], "schema_version": "1.0.0", "queued": false}
$ wrong secret
401 {"code": "AUTHENTICATION_REQUIRED", "message": "this source requires a signed request: X-TP-Timestamp and X-TP-Signature are invalid or outside the replay window", "details": []}
```

Two things refuse with the same 401 (so a probe learns nothing): a signature that does not match the body (one changed byte is enough), and a correct signature over a timestamp more than 300 seconds old. Both were run against the real API:

```text
a signature over a different body (one byte changed)  ->  401 ... invalid or outside the replay window
a correct signature with a timestamp 400 s old        ->  401 ... invalid or outside the replay window
```

Common mistakes: signing a re-serialized copy of the JSON (spaces and key order change the bytes: sign the file you send); a clock that is minutes off (use NTP); putting the secret in the command line of a long-lived process (read it from a secret file).

Next: [3. Receive and verify a webhook](03-receive-and-verify-webhooks.md).
