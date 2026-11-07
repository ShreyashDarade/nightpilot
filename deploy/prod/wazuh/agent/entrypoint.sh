#!/bin/sh
# Wazuh agent container entrypoint: point the agent at the manager, enroll once (password from a Docker secret file), run the agent daemons, keep PID 1 alive.
set -eu
: "${WAZUH_MANAGER:?WAZUH_MANAGER is required}"
NAME="${WAZUH_AGENT_NAME:-$(hostname)}"
CONF=/var/ossec/etc/ossec.conf
# the package leaves MANAGER_IP in <server><address>; the isolation script reads this value to decide what stays reachable
sed -i "0,/<address>.*<\/address>/s##<address>${WAZUH_MANAGER}</address>#" "$CONF"
if [ -n "${WAZUH_REGISTRATION_PASSWORD_FILE:-}" ] && [ -s "$WAZUH_REGISTRATION_PASSWORD_FILE" ]; then
  # agent-auth reads etc/authd.pass when no -P is given, so the password never appears in a process list
  install -m 0640 -o root -g wazuh "$WAZUH_REGISTRATION_PASSWORD_FILE" /var/ossec/etc/authd.pass
fi
if [ ! -s /var/ossec/etc/client.keys ]; then
  for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    /var/ossec/bin/agent-auth -m "$WAZUH_MANAGER" -A "$NAME" && break
    echo "enrollment attempt $i failed; retrying"; sleep 5
  done
fi
[ -s /var/ossec/etc/client.keys ] || { echo "the agent could not enroll with $WAZUH_MANAGER"; exit 1; }
/var/ossec/bin/wazuh-control start
trap '/var/ossec/bin/wazuh-control stop; exit 0' TERM INT
tail -F /var/ossec/logs/ossec.log &
wait $!
