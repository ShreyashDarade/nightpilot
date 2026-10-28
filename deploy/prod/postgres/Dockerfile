# Postgres 16 + pgvector + WAL-G, built from the Docker official image (ECR Public mirror, no Docker Hub rate limit) and the
# PGDG apt repository that image already trusts. Same major version and extensions as the dev image (pgvector/pgvector:pg16).
ARG POSTGRES_IMAGE=public.ecr.aws/docker/library/postgres:16.15-trixie
FROM ${POSTGRES_IMAGE}
ARG PGVECTOR_PKG=postgresql-16-pgvector
# WAL-G: continuous WAL archiving + base backups to S3 (point-in-time recovery). Pinned release, verified by SHA-256.
ARG WALG_VERSION=v3.0.9
ARG WALG_SHA256=4f03ee4679db7f660bfd1b2b8291ac5df247cd2ec48074b60c112f4897299f24
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends "${PGVECTOR_PKG}" curl ca-certificates \
 && curl -fsSL -o /tmp/walg.tgz "https://github.com/wal-g/wal-g/releases/download/${WALG_VERSION}/wal-g-pg-22.04-amd64.tar.gz" \
 && echo "${WALG_SHA256}  /tmp/walg.tgz" | sha256sum -c - \
 && tar -xzf /tmp/walg.tgz -C /tmp && install -m 0755 /tmp/wal-g-pg-22.04-amd64 /usr/local/bin/wal-g && rm -f /tmp/walg.tgz /tmp/wal-g-pg-* \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/local/bin/gosu
COPY --chmod=0755 walg.sh walg-basebackup.sh /usr/local/bin/
# gosu only drops root in the entrypoint; this image always runs as postgres (and gosu's old Go runtime carried CVEs)
USER postgres
