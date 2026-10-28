#!/bin/sh
# One-shot (profile "siem"): least-privilege Elasticsearch identity for the TriagePilot connector + one sample detection
# alert so the connector has something to poll. Uses the `elastic` superuser only here; the API never gets it.
set -eu
ES=${ES_URL:-http://elasticsearch:9200}
EPW=$(cat "${ELASTIC_PASSWORD_FILE:?}")
TPW=$(cat "${TP_ELASTIC_PASSWORD_FILE:?}")
c() { curl -sS -f -u "elastic:$EPW" -H 'Content-Type: application/json' "$@"; }
for i in $(seq 1 120); do c "$ES/_cluster/health?wait_for_status=yellow&timeout=2s" >/dev/null 2>&1 && break; sleep 2; done
c "$ES/_cluster/health" | sed 's/.*"status":"\([a-z]*\)".*/cluster status: \1/'

# read detection alerts + logs; write only to TriagePilot's own search-adapter indices (tp-*)
c -X PUT "$ES/_security/role/triagepilot_connector" -d '{
  "cluster": ["monitor"],
  "indices": [
    {"names": [".alerts-security.alerts-*", ".internal.alerts-security.alerts-*", "logs-*", "tp-sample-alerts*"], "privileges": ["read", "view_index_metadata"]},
    {"names": ["tp-*"], "privileges": ["read", "write", "create_index", "view_index_metadata", "manage"]}
  ]}' >/dev/null
c -X PUT "$ES/_security/user/triagepilot" -d "{\"password\": \"$TPW\", \"roles\": [\"triagepilot_connector\"], \"full_name\": \"TriagePilot connector\"}" >/dev/null
echo "user triagepilot -> role triagepilot_connector"

now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
c -X POST "$ES/tp-sample-alerts/_doc/sample-1?refresh=true" -d "{
  \"@timestamp\": \"$now\", \"kibana.alert.rule.name\": \"Suspicious PowerShell EncodedCommand\",
  \"kibana.alert.severity\": \"high\", \"kibana.alert.risk_score\": 73, \"kibana.alert.workflow_status\": \"open\",
  \"host.name\": \"acme-ws-042\", \"user.name\": \"jdoe\", \"process.command_line\": \"powershell.exe -enc SQBFAFgA\",
  \"threat.technique.id\": [\"T1059.001\"], \"event.kind\": \"signal\"}" >/dev/null
# prove the connector identity works and is read-only outside tp-*
curl -sS -f -u "triagepilot:$TPW" "$ES/tp-sample-alerts/_count" | sed 's/.*"count":\([0-9]*\).*/connector can read sample alerts: \1/'
code=$(curl -s -o /dev/null -w '%{http_code}' -u "triagepilot:$TPW" -X DELETE "$ES/logs-anything")
echo "connector delete outside tp-*: HTTP $code (403 expected)"
