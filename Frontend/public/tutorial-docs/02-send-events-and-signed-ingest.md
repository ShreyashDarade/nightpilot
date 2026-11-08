# 2. Send events to TriagePilot (and sign them)

`POST /v1/ingest/events` takes a batch of events from one **source** and stores them; TriagePilot normalizes them, scores them and runs the detectors. You need a token of an account that holds the `ingest:write` permission (tutorial 1; for a program, use a service account: tutorial 4).

```bash
export TP_URL=https://triagepilot.example.com
export TP_TOKEN=...            # from tutorial 1
```

Examples below use `uuidgen` for the `Idempotency-Key`. If your system has no `uuidgen`, use `python -c "import uuid;print(uuid.uuid4())"` instead, or any string of your own choosing (1 to 128 characters).

## The request

The body is `{"source": "<source>", "events": [ <event>, ... ]}` (1 to 500 events; the whole body at most 8 MiB, a bigger one is refused with `413 PAYLOAD_TOO_LARGE`). Supported sources: `agent`, `cloudtrail`, `elastic`, `falco`, `k8s_audit`, `log_pipeline`, `proxy`, `wazuh`, `winlog`. Each event is the **raw record of that source**, unchanged (a Docker event for `agent`, a Wazuh alert document for `wazuh`, a Windows event for `winlog`); TriagePilot does the mapping.

The examples use real events: two Wazuh alerts, `source` `wazuh`, from a replay of a public capture (the MITRE ATT&CK Evaluations APT29 day-1 data set; the events themselves say `tpReplaySource`: `apt29_evals_day1_manual_2020-05-01225525.json`, lines 1100 and 1652). They were read from the lab stack's stored raw events (`GET /v1/evidence/{id}/raw`) and are sent, unchanged, to the lab's throwaway tenant `tnt_scan_c` as the scan account `manager@c.scan.example`; every answer below is real. `ingest.json` is `{"source": "wazuh", "events": [ <event 1>, <event 2> ]}` and each event looks like this (cut down):

```json
{"@timestamp": "2026-11-07T09:59:53.901Z", "agent": {"id": "000", "name": "d252cd87e01c"}, "decoder": {"name": "windows_eventchannel"}, "location": "EventChannel",
 "rule": {"id": "92213", "level": 15, "description": "Executable file dropped in folder commonly used by malware", "mitre": {"id": ["T1105"]}},
 "data": {"win": {"system": {"channel": "Microsoft-Windows-Sysmon/Operational", "computer": "SCRANTON.dmevals.local", "eventID": "11"},
                  "eventdata": {"image": "C:\\windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "...": "..."}}}, "...": "..."}
```


```bash
curl -sS -i -X POST $TP_URL/v1/ingest/events \
  -H "Authorization: Bearer $TP_TOKEN" \
  -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  --data-binary @ingest.json
```

```text
HTTP/1.1 202 Accepted
X-Request-Id: req_01M6Y7662PQ7JNCEQ2R9590FTN

{"data":{"accepted":2,"duplicates":0,"rejected":[],"schema_version":"1.0.0","queued":true},"meta":{"request_id":"req_01M6Y7662PQ7JNCEQ2R9590FTN","next_cursor":null}}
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
{"data":{"accepted":0,"duplicates":2,"rejected":[],"schema_version":"1.0.0","queued":true},"meta":{"request_id":"req_01M6Y767544V7Q6JHGYFAZAS59","next_cursor":null}}
```

An event TriagePilot cannot use is reported, not fatal:

```bash
curl -sS -X POST $TP_URL/v1/ingest/events -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" -d '{"source":"wazuh","events":[{"hello":"world"}]}'
```
```json
{"data":{"accepted":1,"duplicates":0,"rejected":[],"schema_version":"1.0.0","queued":true},"meta":{"request_id":"req_01M6Y767Z47A7S3HS2J1YV4S3P","next_cursor":null}}
```

On this release (`queued: true`) the event is accepted at the door and checked a moment later, so the answer does not show the problem. It appears in the **dead letters** (an administrator reads them at `GET /v1/admin/dead-letters`, or in the console under Administration), with the reason, and can be replayed once the cause is fixed. This is the real record that event produced:

```json
{"id":"dlq_01M6Y769R4S4E4FBM36010BDAB","source":"wazuh","raw_event_id":"raw_01M6Y768C4M5054YJMKNE00000","reason_code":"MISSING_REQUIRED_FIELD","detail":"timestamp is required","created_at":"2026-11-08T18:37:05.667968Z","replayed_at":null,"replayable":true,"raw_status":"failed"}
```

Where a deployment does not queue (`queued: false`, HTTP 200), the same event is refused in the answer itself, in `rejected`: `[{"index": 0, "code": "MISSING_REQUIRED_FIELD", "message": "..."}]`. That form was not re-run on the release stack.

Errors of the whole request use the usual envelope (tutorial 1): an unknown source is a 422 that lists the supported ones; an empty `events` list is a 422 (`events must not be empty`); `429` and `503` carry `Retry-After`: wait, then resend the **same batch with the same `Idempotency-Key`**.

```json
{"error":{"code":"VALIDATION_ERROR","message":"unsupported source 'nosuchsource'","details":[{"supported":["agent","cloudtrail","elastic","falco","k8s_audit","log_pipeline","proxy","wazuh","winlog"]}]},"meta":{"request_id":"req_01M6Y768XB8S0NAYFDYSKV0W4Z"}}

(and, for an empty list: `422 {"error":{"code":"VALIDATION_ERROR","message":"events must not be empty","details":[]}, ...}`, request `req_01M6Y76A486NHKHGCAZXQ87MGC`)
```

## Signed ingest

A leaked token alone should not let anyone inject events. An administrator can make TriagePilot require a **signature** for a source by storing a signing secret on a `webhook` connector (the optional `config.sources` limits it to the sources it covers):

```bash
curl -sS -X POST $TP_URL/v1/connectors -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d "{\"type\":\"webhook\",\"name\":\"signed pushes\",\"config\":{\"sources\":[\"wazuh\"]},\"secret\":\"$TP_SIGNING_SECRET\"}"
```

The real answer (the secret is never returned; only a reference to where it is kept):

```json
{"data":{"id":"con_01M6Y77G20T8EM5V1GSVCJ3RRB","tenant_id":"tnt_scan_c","type":"webhook","name":"signed pushes","secret_ref":"secret://tnt_scan_c/con_01M6Y77G20T8EM5V1GSVCJ3RRB","config":{"sources":["wazuh"]},"config_version":1,"paused":false,"health":{"status":"healthy","last_success_at":null,"last_error_category":null,"lag_seconds":null,"cursor_at":null,"events_24h":0},"has_indexer_secret":false},"meta":{"request_id":"req_01M6Y77G1R2DXXMPDEVRX850W7","next_cursor":null}}
```

From then on an unsigned push for that source is refused:

```json
{"error":{"code":"AUTHENTICATION_REQUIRED","message":"this source requires a signed request: X-TP-Timestamp and X-TP-Signature are missing","details":[]},"meta":{"request_id":"req_01M6Y77X50F4B5ABHM5ZAJ7JQ1"}}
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
{"data":{"accepted":2,"duplicates":0,"rejected":[],"schema_version":"1.0.0","queued":true},"meta":{"request_id":"req_01M6Y780XVGSW4Q948187GNZFB","next_cursor":null}}
```

(That answer is from sending two other real events of the same capture, lines 4247 and 7392, in `ingest-signed.json`: the two in `ingest.json` were already stored by the unsigned push above and would have answered `duplicates: 2`.)

In Python (standard library only; [`scripts/signed_ingest.py`](scripts/signed_ingest.py)):

```python
body = open("ingest.json", "rb").read()              # sign the EXACT bytes that are sent
timestamp = str(int(time.time()))
signature = "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
# send body with headers X-TP-Timestamp: timestamp, X-TP-Signature: signature
```
The Python script was NOT re-run on the release stack (the machine this page was proven on could not reach the lab's `*.localhost` address from Python; `curl` and OpenSSL could). What is proven is that it signs the same bytes the same way: a test of this console recomputes the OpenSSL recipe above and the Python formula over the same file and compares them.

Two things refuse with the same 401 (so a probe learns nothing): a signature that does not match the body (one changed byte is enough), and a correct signature over a timestamp more than 300 seconds old. Both were run against the real API (each answered `401 AUTHENTICATION_REQUIRED`, "this source requires a signed request: X-TP-Timestamp and X-TP-Signature are invalid or outside the replay window"):

```text
a signature over a different body (one byte changed)  ->  401 ... invalid or outside the replay window    (request req_01M6Y782KZ2M326KYN78D64YC7)
a correct signature with a timestamp 400 s old        ->  401 ... invalid or outside the replay window    (request req_01M6Y7856WCXMZNP7B6MDGPGK9)
```

Common mistakes: signing a re-serialized copy of the JSON (spaces and key order change the bytes: sign the file you send); a clock that is minutes off (use NTP); putting the secret in the command line of a long-lived process (read it from a secret file).

Next: [3. Receive and verify a webhook](03-receive-and-verify-webhooks.md).
