#!/bin/bash
# wazuh-indexer-secadmin (one-shot, wazuh-indexer image): loads the security configuration directory (users, roles, mappings) into the running indexer's
# security index with securityadmin.sh and the admin client certificate. Re-run it (docker compose run --rm wazuh-indexer-secadmin) after wazuh-indexer-init
# has rewritten the files, e.g. after a password rotation: the indexer only reads the files by itself on its very first start.
set -eu
export OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk
export JAVA_HOME=$OPENSEARCH_JAVA_HOME
U=/usr/share/wazuh-indexer/opensearch-security/internal_users.yml
# refuse to load anything but the stack's own three accounts: the image's default internal_users.yml carries well-known demo accounts and passwords
[ -s "$U" ] && grep -q '^tp-filebeat:' "$U" && ! grep -qE '^(kibanaserver|kibanaro|logstash|readall|snapshotrestore|anomalyadmin):' "$U"   || { echo "secadmin: REFUSED: $U is missing, incomplete or contains the image's demo accounts (run wazuh-indexer-init first)" >&2; exit 3; }
# wait for the HTTPS port (any answer, even 401/503): this job must also run when the indexer is "unhealthy" because its accounts are broken (the health check signs in)
i=0
until [ "$(curl -s -o /dev/null -w '%{http_code}' --cacert /usr/share/wazuh-indexer/certs/root-ca.pem https://wazuh-indexer:9200/ 2>/dev/null)" != 000 ]; do
  i=$((i + 1)); [ "$i" -gt 60 ] && { echo "secadmin: the indexer does not answer on 9200" >&2; exit 4; }; sleep 3
done
cd /usr/share/wazuh-indexer/plugins/opensearch-security/tools
./securityadmin.sh -cd /usr/share/wazuh-indexer/opensearch-security -icl \
  -cacert /usr/share/wazuh-indexer/certs/root-ca.pem -cert /usr/share/wazuh-indexer/certs/admin.pem -key /usr/share/wazuh-indexer/certs/admin-key.pem \
  -h wazuh-indexer -p 9200 2>&1 | grep -vE '^\s*$' | tail -25
rc=${PIPESTATUS[0]}
[ "$rc" = 0 ] && echo "secadmin: OK" || echo "secadmin: FAILED ($rc)"
exit "$rc"
