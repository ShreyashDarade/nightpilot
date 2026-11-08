# 5. Query findings and detectors

The **detectors** watch your events and raise **findings**. This page reads both: the catalogue of detectors with your settings, the findings with filters, paging, and how to tune a detector. Everything needs the `protection:read` permission (analyst and up, auditor included); changing a detector needs an administrator.

```bash
export TP_URL=https://triagepilot.example.com
export TP_TOKEN=...        # tutorial 1
```

Examples below use `uuidgen` for the `Idempotency-Key`. If your system has no `uuidgen`, use `python -c "import uuid;print(uuid.uuid4())"` instead, or any string of your own choosing (1 to 128 characters).

Every answer is wrapped as in tutorial 1: `{"data": ..., "meta": ...}`. The examples below show the content of `data` (and `meta.next_cursor` where paging matters).

The findings below were raised by the real detectors from the real recordings of tutorial 4 (an agent that called hosts outside its allow-list).

## The detectors

```bash
curl -sS $TP_URL/v1/detectors -H "Authorization: Bearer $TP_TOKEN"            # all 13; add ?category=ai_agent to filter
```
```json
{"items": [
  {"id": "ai_agent.decoy",           "category": "ai_agent", "title": "Decoy touched",                          "enabled": true, "findings_7d": 0, "proof_state": "proven_real_data"},
  {"id": "ai_agent.egress",          "category": "ai_agent", "title": "Agent called a non-allow-listed host",    "enabled": true, "findings_7d": 4, "proof_state": "proven_real_data"},
  {"id": "ai_agent.identity_policy", "category": "ai_agent", "title": "Agent acted outside its policy",          "enabled": true, "findings_7d": 5, "proof_state": "proven_real_data"}, "..."]}
```

Each detector also carries `description`, `attack_ids`, `required_sources`, its effective `config` (your settings), `config_schema` (a JSON Schema of the settings) and `last_finding_at`. `proof_state` says whether the detector has been proven on real data (`proven_real_data` / `not_yet_proven`). `GET /v1/detectors/{id}` returns one.

## Findings

```bash
curl -sS "$TP_URL/v1/findings?limit=3" -H "Authorization: Bearer $TP_TOKEN"        # newest first
```
```json
{"items": [
  {"id": "fnd_01M6XABW1ERDPT6YFMPYGVYPHS", "detector_id": "ai_agent.egress", "category": "ai_agent", "severity": "high",
   "title": "Agent capture-agent contacted exfil-tutorial.not-allowed.example, which is not allow-listed",
   "entity": {"kind": "agent", "value": "capture-agent"}, "created_at": "2026-11-08T10:13:19.490705Z", "alert_id": "al_01M6XABW148ESMBSZRKABXJMDX"}, "..."],
 "next_cursor": "c1.3"}
```

A finding also has `explanation` (what happened, why it matters, the threshold), `evidence_event_ids` (the events that caused it), `threshold`, `attack_ids`, `proposed_action_id` and the `alert_id` it joined. The same fields are on every route:

| filter | meaning |
|---|---|
| `min_severity=high` | this severity **or worse** (`informational`, `low`, `medium`, `high`, `critical`) |
| `severity=high` | exactly this severity |
| `category=ai_agent` | `intrusion`, `implant`, `supply_chain` or `ai_agent` (on `/v1/findings`) |
| `since=2026-11-08T09:13:40Z` | created at or after this instant: an **ISO 8601 date-time** |
| `limit=2` (1 to 200, default 50), `cursor=...` | paging |

```bash
curl -sS "$TP_URL/v1/findings?min_severity=high&limit=2" -H "Authorization: Bearer $TP_TOKEN"   # next_cursor: "c1.2"
since=$(date -u -d '1 hour ago' +%FT%TZ 2>/dev/null || date -u -v-1H +%FT%TZ)     # GNU date, or macOS/BSD date
curl -sS "$TP_URL/v1/findings?since=$since&category=ai_agent" -H "Authorization: Bearer $TP_TOKEN"
curl -sS "$TP_URL/v1/findings?since=2026-11-09T10:13:40Z" -H "Authorization: Bearer $TP_TOKEN"  # newer than any finding
```
```json
{"items": [], "next_cursor": null}
```

One detector's findings, and the next page (pass `next_cursor` back as `cursor`; it is `null` on the last page):

```bash
curl -sS "$TP_URL/v1/detectors/ai_agent.egress/findings?limit=2" -H "Authorization: Bearer $TP_TOKEN"     # next_cursor "c1.2"
curl -sS "$TP_URL/v1/detectors/ai_agent.egress/findings?limit=2&cursor=c1.2" -H "Authorization: Bearer $TP_TOKEN"   # next_cursor null
```

Bad filters are refused with a 422 that names the parameter:

```text
?min_severity=urgent  -> {"code":"VALIDATION_ERROR","details":[{"loc":["query","min_severity"],"msg":"Input should be 'informational', 'low', 'medium', 'high' or 'critical'"}]}
?since=1700000000     -> {"code":"VALIDATION_ERROR","details":[{"loc":["query","since"],"msg":"Value error, must be an ISO 8601 date-time (for example 2026-11-07T10:00:00Z)"}]}
?limit=1000           -> {"code":"VALIDATION_ERROR","details":[{"loc":["query","limit"],"msg":"Input should be less than or equal to 200"}]}
```

A finding is also an **alert** (`alert_id`): from there the normal scoring, correlation and notification rules apply, and a rule can send it to a webhook (tutorial 3).

## Tune a detector (administrators)

Change a setting, with a written reason (kept in the audit log):

```bash
curl -sS -X PATCH $TP_URL/v1/detectors/ai_agent.egress -H "Authorization: Bearer $TP_TOKEN" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{"config":{"repeat_after_s":600},"reason":"report the same host again after ten minutes"}'
```
```json
{"id": "ai_agent.egress", "enabled": true, "config": {"repeat_after_s": 600, "allowed_hosts": []}, "version": "1.0.1"}
```

The answer shows the detector's effective settings. This example is abbreviated: the real answer also lists every other setting with its default.

A setting is validated against the detector's own schema; a value out of range is refused, and `enabled` must be a real JSON boolean:

```json
{"error":{"code":"VALIDATION_ERROR","message":"config.repeat_after_s must be at least 60","details":[{"field":"config"}]}, ...}
{"error":{"code":"VALIDATION_ERROR","message":"Request validation failed","details":[{"loc":["body","enabled"],"msg":"Input should be a valid boolean"}]}, ...}
```

Setting a key to `null` puts it back to the detector's default; `{"enabled": false, "reason": "..."}` switches a detector off for your tenant.
