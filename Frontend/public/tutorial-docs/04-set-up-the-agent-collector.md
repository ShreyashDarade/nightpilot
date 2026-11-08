# 4. Set up the agent-telemetry collector

The **collector** is a small separate service that ships the evidence the AI-agent detectors need: what your agents' containers do (Docker events) and which hosts they call (the egress gateway's log). It signs in as a **service account that can only send events**, and posts them to `POST /v1/ingest/events` as source `agent`. This page creates the account, registers an agent, runs the collector and shows the result in the API. The examples run against real recordings: Docker events captured from a labelled test container, and real gateway log lines.

```bash
export TP_URL=https://triagepilot.example.com
export TP_TOKEN=...        # an administrator's token (tutorial 1)
```

The answers in sections 1, 2 and 4 are real: taken with `curl` on the lab stack of the release build. The two requests that create something (the service account and the agent) were made on the lab's throwaway tenant `tnt_scan_c` as `admin@c.scan.example`; the collector status in section 4 was read on tenant `tnt_scan_a`, where the lab's own collector runs. Where a block was not re-run on the release stack, the text says so.

Examples below use `uuidgen` for the `Idempotency-Key`. If your system has no `uuidgen`, use `python -c "import uuid;print(uuid.uuid4())"` instead, or any string of your own choosing (1 to 128 characters).

## 1. Create the service account

A dedicated user with the role `ingest_service`. It holds one permission, `ingest:write`, and nothing else. The password is required (a service account signs in with it; an identity provider cannot create or grant this role):

```bash
curl -sS -X POST $TP_URL/v1/admin/users -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"agent-collector@c.scan.example\",\"display_name\":\"Agent collector\",\"role\":\"ingest_service\",\"password\":\"$TP_COLLECTOR_PASSWORD\"}"
```
```json
{"data":{"id":"usr_01M6Y7043PT33ESFAZYFCC2N7D","email":"agent-collector@c.scan.example","display_name":"Agent collector","role":"ingest_service","service_account":true,"status":"active","source":"local","last_login_at":null,"created_at":"2026-11-08T18:33:43.397442Z"},"meta":{"request_id":"req_01M6Y7042HZPADGA2PHAZTQJ9W","next_cursor":null}}
```

Prove what it can and cannot do (sign in as it, as in tutorial 1, then):

```bash
curl -sS $TP_URL/v1/me -H "Authorization: Bearer $SVC_TOKEN"        # "permissions":["ingest:write"]
curl -sS $TP_URL/v1/alerts -H "Authorization: Bearer $SVC_TOKEN"    # 403
```
```json
{"data":{"user":{"id":"usr_01M6Y7043PT33ESFAZYFCC2N7D","email":"agent-collector@c.scan.example","display_name":"Agent collector","role":"ingest_service"},"tenant":{"id":"tnt_scan_c","name":"Scan Tenant C (throwaway)","parent_id":null,"region":"ap-south-1","status":"active"},"permissions":["ingest:write"],"portal":null},"meta":{"request_id":"req_01M6Y7050C809T5QSB5R80TVDB","next_cursor":null}}
{"error":{"code":"PERMISSION_DENIED","message":"You do not have permission to perform this action","details":[]},"meta":{"request_id":"req_01M6Y705HMYFE8TD62QBNPNAC0"}}
```

Put the password in a file (`chmod 600`) or a Docker/Kubernetes secret: the collector reads secrets **only from files**.

## 2. Register the agent

Only **registered** agents are judged by the detectors. The agent's name is what the collector reports: the value of the container's agent label (`tp.agent`, `ai.agent`, `agent`, `agent.id`, `agent.name` or `com.triagepilot.agent`) and the name in the egress client map below. The allow-list is what the agent may reach; anything else becomes a finding:

```bash
curl -sS -X POST $TP_URL/v1/agents -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{"name":"capture-agent","kind":"external","allowed_actions":["echo"],"allowed_egress":["api.openai.com","api.anthropic.com"]}'
```
```json
{"data":{"id":"agn_01M6Y7067GVEB2MEEBRSZ3DAE4","name":"capture-agent","kind":"external","allowed_actions":["echo"],"allowed_egress":["api.openai.com","api.anthropic.com"],"decoy_count":0,"disabled":false,"findings_7d":0,"last_seen_at":null,"created_at":"2026-11-08T18:33:45.456611Z","decoy_markers":null},"meta":{"request_id":"req_01M6Y7066JGZT9ZR7MN2TJXWM0","next_cursor":null}}
```

## 3. Configure and run the collector

It is configured by environment variables (secrets as files). The collector is part of the API image: `python -m triagepilot.connectors.agent_collector`. In the production compose it is the `agent` profile (`docker compose --profile agent up -d`) with a Docker **socket proxy** (the only service that sees the Docker socket, with every API section off except events) and the gateway's log volume mounted read-only.

| variable | meaning |
|---|---|
| `TP_COLLECTOR_API_URL` | your TriagePilot (https; plain http needs `TP_COLLECTOR_ALLOW_HTTP=1`, for a development stack only) |
| `TP_COLLECTOR_EMAIL`, `TP_COLLECTOR_PASSWORD_FILE` | the service account and the file with its password |
| `TP_COLLECTOR_SIGNING_SECRET_FILE` | the signing secret, **when signed ingest is on for source `agent`** (tutorial 2) |
| `DOCKER_HOST` | `tcp://docker-socket-proxy:2375` (a `unix://` socket is refused: the collector never opens the Docker socket) |
| `TP_COLLECTOR_DOCKER_SCOPE` | `labelled` (default: only containers with an agent label) or `all` |
| `TP_COLLECTOR_EGRESS_LOG` | the gateway's `sni` log, for example `/var/log/egress/sni.log` |
| `TP_COLLECTOR_EGRESS_CLIENTS` | `10.231.20.10=my-agent,10.231.21.0/24=other-agent`: which client address is which registered agent |
| `TP_COLLECTOR_STATE_DIR` | a persistent volume for `cursors.json` (a restart then neither loses nor repeats an event) |

A laptop run without agent containers uses [`scripts/docker_events_replay.py`](scripts/docker_events_replay.py), a **development stand-in** that serves recorded Docker events on `GET /events` like the proxy does:

```bash
python docker_events_replay.py recorded-agent-events.jsonl 2375 &
export TP_COLLECTOR_API_URL=http://127.0.0.1:8790 TP_COLLECTOR_ALLOW_HTTP=1
export TP_COLLECTOR_EMAIL=agent-collector@c.scan.example TP_COLLECTOR_PASSWORD_FILE=./svc_password.txt
export DOCKER_HOST=tcp://127.0.0.1:2375 TP_COLLECTOR_DOCKER_SCOPE=labelled TP_COLLECTOR_DOCKER_LOOKBACK_S=86400
export TP_COLLECTOR_EGRESS_LOG=./sni.log TP_COLLECTOR_EGRESS_CLIENTS="172.23.0.6=capture-agent" TP_COLLECTOR_EGRESS_START=beginning
python -m triagepilot.connectors.agent_collector
```

### A failure you may meet

With signed ingest on for source `agent` (tutorial 2) and no signing secret given, the collector cannot deliver and says so. This is the status a collector reported in a development run; it was NOT re-run on the release stack:

```text
"shipper": {"state": "auth_failed", "last_error": "unauthorized", "consecutive_failures": 2, "shipped": 0, ...}
WARNING delivery to the API failed (unauthorized); retrying in 30 s
```

Fix: add `TP_COLLECTOR_SIGNING_SECRET_FILE` and restart. Nothing was lost: the cursors only move after the API accepted the events.

### Health

The collector listens only on its health port (default `127.0.0.1:8099`): `/healthz` (alive), `/readyz` (no producer in error and deliveries succeeding; 503 otherwise) and `/status`. This `/status` is from a development run, not re-run on the release stack (the lab's collector runs in a container whose health port is not published); the API's own view of the collector, in the next section, was read on the release stack:

```json
{"sources":[["docker","ok",5],["egress_gateway","ok",5]],
 "shipper":{"state":"ok","last_ship_at":"2026-11-08T10:11:41.604747+00:00","last_error":null,"consecutive_failures":0,"batches":1,"shipped":10,"duplicates":0,"rejected":0,"dropped":0,"queue_depth":0,"queue_max":5000},
 "heartbeat":{"last_ok_at":"2026-11-08T10:12:50.650718+00:00","last_error":null}}
```

## 4. See it in TriagePilot

The collector sends a heartbeat every 30 s; the AI-agent-safety page (and the API) shows it:

```bash
curl -sS $TP_URL/v1/protection/ai-agent-safety -H "Authorization: Bearer $TP_TOKEN" | jq .data.collector
```
```json
{"status":"connected","connected":true,"collector_id":"agent-collector","version":"agent-collector-1.0.0","last_seen_at":"2026-11-08T18:33:16.404888Z",
 "last_event_at":"2026-11-08T17:44:05Z","delivery":"ok","queue_depth":0,
 "sources":[{"name":"docker","state":"ok","last_event_at":null,"events_total":0,"errors_total":0,"last_error":null},
            {"name":"egress_gateway","state":"ok","last_event_at":"2026-11-08T17:44:05Z","events_total":4,"errors_total":0,"last_error":null}]}
```

`status` is `never_seen`, `connected` or `stale` (no heartbeat for a while). In this answer the lab's collector is connected and its deliveries are accepted; it has shipped 4 egress-gateway events and no Docker events (`events_total: 0`: no agent container ran on the lab stack), and an unreported source would say so instead of showing a count.

## Honest limits

* Egress is attributed by **client address** (the gateway sees nothing else): give each agent a fixed address or subnet. A container that shares an address with something that is not an agent is attributed to that agent.
* The Docker producer needs the socket proxy, which is a lab / Compose trust boundary; on Kubernetes only the egress-log producer applies.
* The collector signs in with a password; there is no API-key credential in the product yet.

Next: [5. Query findings and detectors](05-query-findings-and-detectors.md).
