# A real Wazuh agent for the prod-shaped stack (lane T): Debian + the official wazuh-agent package (GPG-verified apt repository), enrolled to the stack's
# wazuh-manager, with TriagePilot's active-response script installed where the manager's `isolate-host` command expects it.
# Build context is deploy/prod/wazuh (so the script is taken from active-response/isolate-host.py, the single copy).
ARG BASE_IMAGE=public.ecr.aws/docker/library/debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
FROM ${BASE_IMAGE}
ARG WAZUH_VERSION=4.12.0-1
# Wazuh's package-signing key, pinned: the build fails if the downloaded key is not this one
ARG WAZUH_KEY_FPR=0DCFCA5547B19D2A6099506096B3EE5F29111145
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends ca-certificates curl gnupg python3 iptables procps \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o /tmp/wazuh.key \
 && test "$(gpg --show-keys --with-colons /tmp/wazuh.key | awk -F: '/^fpr/ {print $10; exit}')" = "${WAZUH_KEY_FPR}" \
 && gpg --dearmor < /tmp/wazuh.key > /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_VERSION}" \
 && apt-get purge -y curl gnupg \
 && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* /tmp/wazuh.key /etc/apt/sources.list.d/wazuh.list \
 && (rm -f /usr/local/bin/pip* ; true)
COPY --chown=root:wazuh --chmod=0750 active-response/isolate-host.py /var/ossec/active-response/bin/isolate-host
COPY --chmod=0755 agent/entrypoint.sh /opt/tp/entrypoint.sh
# a Windows checkout has CRLF line endings, which turn the shebang into "python3\r" and the script silently never runs: normalise at build time
RUN sed -i 's/\r$//' /var/ossec/active-response/bin/isolate-host /opt/tp/entrypoint.sh
ENTRYPOINT ["/bin/sh", "/opt/tp/entrypoint.sh"]
