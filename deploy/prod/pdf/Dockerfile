# PDF renderer sidecar: Gotenberg (Chromium-only build), with the Debian packages (Chromium itself, expat, brotli, ...)
# brought up to the current security updates at build time. Runs as Gotenberg's non-root user.
ARG GOTENBERG_IMAGE=gotenberg/gotenberg:8.39.0-chromium
FROM ${GOTENBERG_IMAGE}
USER root
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
USER gotenberg
