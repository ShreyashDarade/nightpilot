#!/bin/sh
# Setup-and-hold (profile "siem"): least-privilege Elasticsearch identity for the TriagePilot connector + one sample detection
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

# The Elastic Security detection-alerts index (what Kibana's detection engine writes). Kibana is not part of the stand-in, so
# the alert document is written directly, in the detection engine's field layout; the connector reads it in
# api=elasticsearch mode. Mapping: the connector sorts on @timestamp and kibana.alert.uuid (keyword).
IDX=.alerts-security.alerts-default
code=$(curl -s -o /dev/null -w '%{http_code}' -u "elastic:$EPW" "$ES/$IDX")
if [ "$code" != 200 ]; then
  c -X PUT "$ES/$IDX" -d '{"mappings": {"properties": {
    "@timestamp": {"type": "date"},
    "kibana": {"properties": {"alert": {"properties": {"uuid": {"type": "keyword"}, "severity": {"type": "keyword"},
      "risk_score": {"type": "float"}, "workflow_status": {"type": "keyword"}, "reason": {"type": "text"},
      "rule": {"properties": {"name": {"type": "keyword"}, "uuid": {"type": "keyword"}, "rule_id": {"type": "keyword"}}}}}}},
    "host": {"properties": {"name": {"type": "keyword"}}}, "user": {"properties": {"name": {"type": "keyword"}}}}}}' >/dev/null
fi
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
uuid=$(cat /proc/sys/kernel/random/uuid)
c -X POST "$ES/$IDX/_doc/$uuid?refresh=true" -d "{
  \"@timestamp\": \"$now\", \"event\": {\"kind\": \"signal\"},
  \"kibana\": {\"alert\": {\"uuid\": \"$uuid\", \"severity\": \"high\", \"risk_score\": 73, \"workflow_status\": \"open\",
    \"reason\": \"process event with process powershell.exe, by jdoe on tp-elastic-ws-042 created high alert Suspicious PowerShell EncodedCommand.\",
    \"rule\": {\"name\": \"Suspicious PowerShell EncodedCommand\", \"uuid\": \"6b1c-tp-demo\", \"rule_id\": \"tp-demo-powershell-enc\",
      \"threat\": [{\"framework\": \"MITRE ATT&CK\", \"technique\": [{\"id\": \"T1059.001\", \"name\": \"PowerShell\"}]}]}}},
  \"host\": {\"name\": \"tp-elastic-ws-042\"}, \"user\": {\"name\": \"jdoe\"},
  \"process\": {\"name\": \"powershell.exe\", \"command_line\": \"powershell.exe -enc SQBFAFgA\"},
  \"source\": {\"ip\": \"10.20.4.42\"}}" >/dev/null
echo "detection alert written: $IDX/$uuid at $now"
# prove the connector identity works and is read-only outside tp-*
curl -sS -f -u "triagepilot:$TPW" "$ES/$IDX/_count" | sed 's/.*"count":\([0-9]*\).*/connector can read detection alerts: \1/'
code=$(curl -s -o /dev/null -w '%{http_code}' -u "triagepilot:$TPW" -X DELETE "$ES/logs-anything")
echo "connector delete outside tp-*: HTTP $code (403 expected)"

# Hold, do not exit. A one-shot that nothing depends on makes `docker compose up --wait` fail ("container ... exited (0)"), and a service that waits for this one cannot
# tell "done" from "crashed" by its exit. So: report healthy once everything above succeeded (set -e: any failure exits non-zero, which fails `up --wait` as it should) and idle.
touch /tmp/setup.done
echo "elastic setup complete; holding so the stack reports a healthy service instead of an exited container"
trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
