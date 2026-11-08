# 1. Sign in and call the API

Every call to the TriagePilot API is an HTTPS request with a **bearer token**. This page shows how to get one, what the answers look like, how errors are reported, and how to retry a write safely.

All outputs below are real answers of a running TriagePilot (the release build), taken with `curl` on the lab stack as the scan account `admin@a.scan.example` (tenant `tnt_scan_a`). The requests that create something were made on the lab's throwaway tenant `tnt_scan_c` (`admin@c.scan.example`). Tokens and cookies are redacted where marked, and some response headers are left out. Placeholders you set yourself:

```bash
export TP_URL=https://triagepilot.example.com     # the address of your TriagePilot
export TP_EMAIL=you@example.com
export TP_PASSWORD='...'                           # never put a real password in a script you commit
```

## Get a token

People sign in through your identity provider (the console does this for you). A **program** (a script, a collector, a CI job) signs in with a **service account** and a password:

```bash
curl -sS -i -X POST $TP_URL/v1/auth/login -H "Content-Type: application/json" \
  -d "{\"email\":\"$TP_EMAIL\",\"password\":\"$TP_PASSWORD\"}"
```

```text
HTTP/1.1 200 OK
Cache-Control: no-store
Content-Type: application/json
Set-Cookie: tp_refresh=<redacted>; HttpOnly; Max-Age=43200; Path=/v1/auth; SameSite=strict; Secure
X-Request-Id: req_01M6Y6R81P7Y86RR1SARFXHWMM

{"data":{"token":"eyJ...<redacted>","user":{"id":"usr_scan_a_admin","email":"admin@a.scan.example","display_name":"Scan A admin","role":"admin"},"tenants":[{"id":"tnt_scan_a","name":"Scan Tenant A","parent_id":null,"region":"ap-south-1","status":"active"}]},"meta":{"request_id":"req_01M6Y6R81P7Y86RR1SARFXHWMM","next_cursor":null}}
```

Keep `data.token` in a variable (`export TP_TOKEN=...`):

* The **access token lives 15 minutes in the shipped deployment** (`TP_JWT_TTL_S` is 900 seconds there; the code's own default is 8 hours, and production refuses a value above 1 hour). A program signs in again before it expires (the agent collector does so every 10 minutes and logs the old session out first).
* In production, password sign-in is **off by default**: the identity provider is the only door for people. It is switched on for service accounts with `TP_LOCAL_LOGIN=1`; every such sign-in is audited as a break-glass login. There are no long-lived API keys yet.
* The `Set-Cookie: tp_refresh` header is for browsers (it renews the token). A script ignores it. Browsers also send an `Origin` header, and the refresh and logout calls check it (CSRF guard): a program that uses them without an `Origin` is refused in production.

## Call something

Send the token in the `Authorization` header. `GET /v1/me` says who you are and what you may do:

```bash
curl -sS $TP_URL/v1/me -H "Authorization: Bearer $TP_TOKEN"
```

```json
{"data":{"user":{"id":"usr_scan_a_admin","email":"admin@a.scan.example","display_name":"Scan A admin","role":"admin"},
 "tenant":{"id":"tnt_scan_a","name":"Scan Tenant A","parent_id":null,"region":"ap-south-1","status":"active"},
 "permissions":["actions:approve","actions:dry_run","actions:execute","actions:propose", "...47 more..."],"portal":null},"meta":{"request_id":"req_01M6Y6RQ14DE9V0BQ3M80PJMP0","next_cursor":null}}
```

Every answer has the same shape: `{"data": ..., "meta": {"request_id": ..., "next_cursor": ...}}`. A list is paged: ask for `?limit=2`, and pass `meta.next_cursor` back as `?cursor=...` for the next page (it is `null` on the last page).

```bash
curl -sS "$TP_URL/v1/alerts?limit=2" -H "Authorization: Bearer $TP_TOKEN"
```

The first of the two alerts that came back (its other fields are left out here), and the `meta` of the answer:

```json
{"data":[{"id":"al_01M6TQ7TR2TR12T2JCT9K64594","title":"Executable file dropped in folder commonly used by malware","priority":"high","status":"escalated", "...": "..."}, {"...": "second alert"}],
 "meta":{"request_id":"req_01M6Y6RR1WJ3510VF7JGCTSQ4B","next_cursor":"c1.2"}}
```

The `X-Request-ID` response header (and `meta.request_id`) identifies the request in the server log: quote it when you ask for help.

## Errors

Every error has the same envelope, with a stable `code` you can switch on:

```bash
curl -sS -i $TP_URL/v1/me          # no token
```

```text
HTTP/1.1 401 Unauthorized
{"error":{"code":"AUTHENTICATION_REQUIRED","message":"Authentication required","details":[]},"meta":{"request_id":"req_01M6Y6RT0FZQY105KJV1PC8B6K"}}
```

| HTTP | `error.code` | What to do |
|---|---|---|
| 401 | `AUTHENTICATION_REQUIRED` | no token, an expired token, or a bad signature (see tutorial 2): sign in again |
| 403 | `PERMISSION_DENIED` | the account's role does not allow this call (a service account for ingest can only send events) |
| 404 | `NOT_FOUND` | the id does not exist, or belongs to another tenant (the two look the same on purpose) |
| 409 | `CONFLICT` | the request clashes with the state of the resource, or an `Idempotency-Key` was reused with a different body |
| 422 | `VALIDATION_ERROR` | `error.details` names the field and what is wrong |
| 429 | `RATE_LIMITED` | wait `Retry-After` seconds |
| 503 | `SERVICE_BUSY` | the service is shedding load: wait `Retry-After` seconds and retry the same request |

A 5xx or 503 never contains a stack trace, a path or a host name; the `request_id` is the handle.

## Write safely: `Idempotency-Key`

Almost every `POST` that creates or changes something needs an `Idempotency-Key` header: any string of 1 to 128 printable characters that **you** choose (a UUID is right; if your system has no `uuidgen`, `python -c "import uuid;print(uuid.uuid4())"` makes one). The exceptions: sign-in (`/v1/auth/login`) and re-authentication (`/v1/auth/reauth`) take none, and creating or changing a notification rule accepts one but does not require it. Without it you get a 422:

```bash
curl -sS -X POST $TP_URL/v1/agents -H "Authorization: Bearer $TP_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"tutorial-agent","kind":"external"}'
```
```json
{"error":{"code":"VALIDATION_ERROR","message":"Idempotency-Key header is required for this operation","details":[]},"meta":{"request_id":"req_01M6Y6RT690NN3MSVFXEBPE4YE"}}
```

With a key, the request is done once, however many times you send it:

```bash
curl -sS -i -X POST $TP_URL/v1/agents -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: tutorial-1" \
  -H "Content-Type: application/json" -d '{"name":"tutorial-agent","kind":"external"}'
```
```text
HTTP/1.1 201 Created
{"data":{"id":"agn_01M6Y6SGKKVGAH3H4YDW1JMVJP","name":"tutorial-agent","kind":"external","allowed_actions":[],"allowed_egress":[],"decoy_count":0,"disabled":false,"findings_7d":0,"last_seen_at":null,"created_at":"2026-11-08T18:30:06.706878Z","decoy_markers":null},"meta":{"request_id":"req_01M6Y6SGJ0T18148XRAD143YWQ","next_cursor":null}}
```

The same request again with the same key does **not** create a second agent; you get the first answer back, marked `Idempotent-Replay: true`:

```text
HTTP/1.1 201 Created
Idempotent-Replay: true
{"data":{"id":"agn_01M6Y6SGKKVGAH3H4YDW1JMVJP","kind":"external","name":"tutorial-agent","disabled":false,"created_at":"2026-11-08T18:30:06.706878Z", "...": "same agent"}}
```

The same key with a different body is refused (`409 CONFLICT`, "Idempotency-Key was already used with a different request"); this is the real answer:

```json
{"error":{"code":"CONFLICT","message":"Idempotency-Key was already used with a different request","details":[]},"meta":{"request_id":"req_01M6Y6SH5D7GB6HQDV5JG2TQG4"}}
```

 Retry a network failure or a 503 with the **same key**; use a **new key** for a new action.

Next: [2. Send events (and sign them)](02-send-events-and-signed-ingest.md).
