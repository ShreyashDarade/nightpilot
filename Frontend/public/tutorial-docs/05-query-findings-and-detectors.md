# 5. Query findings and detectors

The **detectors** watch your events and raise **findings**. This page reads both: the catalogue of detectors with your settings, the findings with filters, paging, and how to tune a detector. Everything needs the `protection:read` permission (analyst and up, auditor included); changing a detector needs an administrator.

```bash
export TP_URL=https://triagepilot.example.com
export TP_TOKEN=...        # tutorial 1
```

Examples below use `uuidgen` for the `Idempotency-Key`. If your system has no `uuidgen`, use `python -c "import uuid;print(uuid.uuid4())"` instead, or any string of your own choosing (1 to 128 characters).

Every answer is wrapped as in tutorial 1: `{"data": ..., "meta": ...}`. The examples below show the content of `data` (and `meta.next_cursor` where paging matters).

The answers below are real: taken on the lab stack as the scan account `analyst@a.scan.example` (tenant `tnt_scan_a`), whose findings were raised by the real detectors on the replay of a public attack capture (the APT3 scenario). The one request that changes something (tuning a detector) was made on the lab's throwaway tenant `tnt_scan_c`, as `admin@c.scan.example`. Only a few fields of long answers are shown, and `...` marks what was left out.

## The detectors

```bash
curl -sS "$TP_URL/v1/detectors?category=implant" -H "Authorization: Bearer $TP_TOKEN"     # without ?category you get all 13
```
```json
{"items": [
  {"id": "implant.beaconing",         "category": "implant", "title": "Beaconing to a rare destination",                "enabled": true, "findings_7d": 2,  "proof_state": "proven_real_data", "...": "..."},
  {"id": "implant.c2_pipe",           "category": "implant", "title": "Command-and-control named pipe",                 "enabled": true, "findings_7d": 6,  "proof_state": "proven_real_data", "...": "..."},
  {"id": "implant.injection_chain",   "category": "implant", "title": "Process injection followed by network activity", "enabled": true, "findings_7d": 3,  "proof_state": "proven_real_data", "...": "..."},
  {"id": "implant.persistence",       "category": "implant", "title": "Persistence installed",                          "enabled": true, "findings_7d": 22, "proof_state": "proven_real_data", "...": "..."}]}
```
The `meta` of that answer was `{"request_id":"req_01M6Y6X4STCW3Q165KTS810J5Q","next_cursor":null}`. Two of the 13 detectors, `intrusion.credential_then_lateral` and `intrusion.privilege_escalation_chain`, answered `"proof_state": "not_yet_proven"` with `findings_7d: 0` on this stack: they are on, but have not been proven on real data yet, and the answer says so.

Each detector also carries `description`, `attack_ids`, `required_sources`, its effective `config` (your settings), `config_schema` (a JSON Schema of the settings) and `last_finding_at`. `proof_state` says whether the detector has been proven on real data (`proven_real_data` / `not_yet_proven`). `GET /v1/detectors/{id}` returns one.

## Findings

```bash
curl -sS "$TP_URL/v1/detectors/implant.beaconing/findings?limit=1" -H "Authorization: Bearer $TP_TOKEN"     # newest first
```
```json
{"items": [
  {"id": "fnd_01M6XPSEVSW6NTYRMASQ6XSCEG", "detector_id": "implant.beaconing", "detector_version": "1.0.2", "category": "implant", "severity": "medium",
   "title": "powershell.exe on hr001 calls 10.0.10.106:443 every ~6s",
   "explanation": "On host hr001, powershell.exe connected to 10.0.10.106:443 133 times over 797 seconds with gaps averaging 6 s and a jitter of 0.25 (the limit is 0.25); only 1 host(s) called this destination. ...",
   "entity": {"kind": "host", "value": "hr001"},
   "evidence_event_ids": ["evt_01M6XPN7N30XSZ9Z0BFQW3RYKD", "evt_01M6XPNAFQ8WK9B0YW82YMV9TZ", "...18 more..."],
   "threshold": {"name": "jitter_cv", "unit": "stddev/mean of gaps", "limit": 0.25, "observed": 0.249},
   "attack_ids": ["T1071", "T1071.001", "T1573", "T1095", "T1571"],
   "alert_id": "al_01M6WT6F7AE4EW0TQZ388TGF9N", "proposed_action_id": null, "created_at": "2026-11-08T13:50:27.654395Z"}],
 "next_cursor": "c1.1"}
```

`GET /v1/findings` (all detectors) takes the same filters. On this lab stack it also lists findings that earlier automated test runs created on their own test hosts, so the examples here read one detector's findings, which are all on the replayed host.

A finding also has `explanation` (what happened, why it matters, the threshold), `evidence_event_ids` (the events that caused it), `threshold`, `attack_ids`, `proposed_action_id` and the `alert_id` it joined, as in the answer above. The same filters work on every route:

| filter | meaning |
|---|---|
| `min_severity=high` | this severity **or worse** (`informational`, `low`, `medium`, `high`, `critical`) |
| `severity=high` | exactly this severity |
| `category=implant` | `intrusion`, `implant`, `supply_chain` or `ai_agent` (on `/v1/findings`) |
| `since=2026-11-08T13:00:00Z` | created at or after this instant: an **ISO 8601 date-time** |
| `limit=2` (1 to 200, default 50), `cursor=...` | paging |

```bash
curl -sS "$TP_URL/v1/detectors/implant.beaconing/findings?min_severity=high&limit=2" -H "Authorization: Bearer $TP_TOKEN"
since=$(date -u -d '1 hour ago' +%FT%TZ 2>/dev/null || date -u -v-1H +%FT%TZ)     # GNU date, or macOS/BSD date
curl -sS "$TP_URL/v1/detectors/implant.beaconing/findings?since=$since" -H "Authorization: Bearer $TP_TOKEN"
curl -sS "$TP_URL/v1/detectors/implant.beaconing/findings?since=2099-01-01T00:00:00Z" -H "Authorization: Bearer $TP_TOKEN"  # newer than any finding
```
```json
{"items": [], "next_cursor": null}
```

On the lab stack the first query is empty because every beaconing finding there is `medium` (none is `high` or worse), and the third because no finding can be newer than the year 2099: a filter that matches nothing is an empty list, not an error.

One detector's findings, and the next page (pass `next_cursor` back as `cursor`; it is `null` on the last page):

```bash
curl -sS "$TP_URL/v1/detectors/implant.beaconing/findings?limit=1" -H "Authorization: Bearer $TP_TOKEN"                  # next_cursor "c1.1"
curl -sS "$TP_URL/v1/detectors/implant.beaconing/findings?limit=1&cursor=c1.1" -H "Authorization: Bearer $TP_TOKEN"     # next_cursor null
```

The second page held the one remaining finding (`fnd_01M6WT6F7CSH0FQYQ4CF0XZHK6`, the same host a few hours earlier, from detector version `1.0.1`).

Bad filters are refused with a 422 that names the parameter:

```text
GET /v1/findings?min_severity=urgent  -> 422 {"error":{"code":"VALIDATION_ERROR","message":"Request validation failed","details":[{"loc":["query","min_severity"],"msg":"Input should be 'informational', 'low', 'medium', 'high' or 'critical'"}]},"meta":{"request_id":"req_01M6Y6WBTXQQ11XX357GTNAMV7"}}
GET /v1/findings?since=1700000000     -> 422 {"error":{"code":"VALIDATION_ERROR","message":"Request validation failed","details":[{"loc":["query","since"],"msg":"Value error, must be an ISO 8601 date-time (for example 2026-11-07T10:00:00Z)"}]},"meta":{"request_id":"req_01M6Y6WGQ7PYG304MBG1RK99PP"}}
GET /v1/findings?limit=1000           -> 422 {"error":{"code":"VALIDATION_ERROR","message":"Request validation failed","details":[{"loc":["query","limit"],"msg":"Input should be less than or equal to 200"}]},"meta":{"request_id":"req_01M6Y6WJ2BE0BPXTQQER9672Z9"}}
```

A finding is also an **alert** (`alert_id`): from there the normal scoring, correlation and notification rules apply, and a rule can send it to a webhook (tutorial 3).

## Tune a detector (administrators)

Change a setting, with a written reason (kept in the audit log):

```bash
curl -sS -X PATCH $TP_URL/v1/detectors/implant.beaconing -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{"config":{"min_connections":10},"reason":"ten connections before a host is flagged"}'
```
```json
{"data":{"id":"implant.beaconing","category":"implant","title":"Beaconing to a rare destination","version":"1.0.2","enabled":true,
 "config":{"min_connections":10,"min_span_s":120,"max_cv":0.25,"min_interval_s":5,"max_interval_s":7200,"rare_max_hosts":2,"window_s":14400,"infrastructure_processes":["system","lsass.exe","...": "..."],"infrastructure_ports":["..."]},
 "proof_state":"proven_real_data","findings_7d":0,"last_finding_at":null,"...":"..."},"meta":{"request_id":"req_01M6Y6XHYZ7S5RPR00WPGSSX9X","next_cursor":null}}
```

The answer shows the detector's effective settings: the one you changed (`min_connections` was 8) and every other setting with its default. Some fields (the description, the settings schema, the proof note) are left out here.

A setting is validated against the detector's own schema; a value out of range is refused, and `enabled` must be a real JSON boolean:

```json
{"error":{"code":"VALIDATION_ERROR","message":"config.min_connections must be at least 5","details":[{"field":"config"}]},"meta":{"request_id":"req_01M6Y6XJJ2X1DZFNBY3TQNV577"}}
{"error":{"code":"VALIDATION_ERROR","message":"Request validation failed","details":[{"loc":["body","enabled"],"msg":"Input should be a valid boolean"}]},"meta":{"request_id":"req_01M6Y6XK4A0BH4QYVPEGRDDZXD"}}
```

The first was sent with `"min_connections":0`, the second with `"enabled":"yes"`.

Setting a key to `null` puts it back to the detector's default (`{"config":{"min_connections":null},"reason":"back to the default"}` answered 200 and `min_connections` was 8 again); `{"enabled": false, "reason": "..."}` switches a detector off for your tenant.
