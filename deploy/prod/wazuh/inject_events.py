"""Raise real Wazuh alerts in the stand-in manager (run INSIDE the wazuh-manager container with Wazuh's own python):

    docker compose -p tp-prod -f deploy/prod/docker-compose.yml exec -T wazuh-manager \
      /var/ossec/framework/python/bin/python3 - < deploy/prod/wazuh/inject_events.py

Log lines go to analysisd's local queue socket exactly as logcollector delivers a monitored file, so decoding, rule matching
(sshd 5710/5716, brute-force correlation 5712/5720), alerts.json, the bundled Filebeat and the wazuh-alerts-* index are all
the product's own path. Nothing here bypasses the manager.
"""

import os
import socket
import time

SOCK = "/var/ossec/queue/sockets/queue"
HOST = "tp-wazuh-host-07"
SRC = os.environ.get("TP_INJECT_SRCIP", "100.64.77.77")  # CGNAT range, absent from the seed data: the alert is traceable
now = time.strftime("%b %e %H:%M:%S", time.localtime())
lines = [f"{now} {HOST} sshd[{4200 + i}]: Failed password for invalid user admin from {SRC} port {52200 + i} ssh2" for i in range(10)]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.connect(SOCK)
for line in lines:
    s.send(f"1:/var/log/auth.log:{line}".encode())
    time.sleep(0.2)
print(f"sent {len(lines)} sshd events for {HOST} from {SRC} to analysisd")
