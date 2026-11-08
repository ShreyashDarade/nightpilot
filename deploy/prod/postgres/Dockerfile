# Postgres 16 + pgvector + WAL-G, built from the Docker official image (ECR Public mirror, no Docker Hub rate limit) and the
# PGDG apt repository that image already trusts. Same major version and extensions as the dev image (pgvector/pgvector:pg16).
ARG POSTGRES_IMAGE=public.ecr.aws/docker/library/postgres:16.15-trixie@sha256:f9a7b9ebf6f56201f949db745e47bc423c0f0f8294bafe991cc10bf74b029657
ARG GO_IMAGE=public.ecr.aws/docker/library/golang:1.27.3-trixie@sha256:af1bfc2614ebb1dbd31af514b78740fd678850e76498762b425ecee4c5c6ea80

# WAL-G (continuous WAL archiving + base backups to S3 -> point-in-time recovery), built from the pinned release tag with a
# current Go toolchain and patched dependencies: the upstream release binary is built with Go 1.25 and older grpc / x/net /
# go-jose modules that trivy flags. libsodium (client-side encryption) is linked from Debian's package.
FROM ${GO_IMAGE} AS walg
ARG WALG_VERSION=v3.0.9
RUN apt-get update && apt-get install -y --no-install-recommends libsodium-dev && rm -rf /var/lib/apt/lists/* \
 && git clone --depth 1 --branch "${WALG_VERSION}" https://github.com/wal-g/wal-g.git /src/wal-g
WORKDIR /src/wal-g
RUN go get google.golang.org/grpc@v1.83.2 golang.org/x/net@v0.62.0 github.com/go-jose/go-jose/v4@v4.1.6 \
 && go mod tidy \
 && cd main/pg && CGO_ENABLED=1 go build -mod=mod -trimpath -tags libsodium \
      -ldflags "-s -w -X github.com/wal-g/wal-g/cmd/pg.walgVersion=${WALG_VERSION} -X github.com/wal-g/wal-g/cmd/pg.gitRevision=release" \
      -o /tmp/wal-g . \
 && /tmp/wal-g --version

FROM ${POSTGRES_IMAGE}
ARG PGVECTOR_PKG=postgresql-16-pgvector
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends "${PGVECTOR_PKG}" libsodium23 \
 && apt-get purge -y gnupg dirmngr gnupg-l10n gpg gpg-agent gpgconf gpgsm \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/local/bin/gosu
COPY --from=walg /tmp/wal-g /usr/local/bin/wal-g
COPY --chmod=0755 walg.sh walg-basebackup.sh /usr/local/bin/
# gosu only drops root in the entrypoint; this image always runs as postgres (and gosu's old Go runtime carried CVEs)
USER postgres
