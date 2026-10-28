# Postgres 16 + pgvector, built from the Docker official image (ECR Public mirror, no Docker Hub rate limit) and the
# PGDG apt repository that image already trusts. Same major version and extensions as the dev image (pgvector/pgvector:pg16).
ARG POSTGRES_IMAGE=public.ecr.aws/docker/library/postgres:16.10-bookworm
FROM ${POSTGRES_IMAGE}
ARG PGVECTOR_PKG=postgresql-16-pgvector
RUN apt-get update \
 && apt-get install -y --no-install-recommends "${PGVECTOR_PKG}" \
 && rm -rf /var/lib/apt/lists/*
USER postgres
