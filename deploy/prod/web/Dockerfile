# Prod edge image: the built React console (static) served by Caddy, which also terminates TLS and proxies /v1 to the API.
# Build context = repo root:  docker build -f deploy/prod/web/Dockerfile .
# Base images come from the ECR Public mirror of the Docker official images (pinned; no Docker Hub rate limit).
ARG NODE_IMAGE=public.ecr.aws/docker/library/node:22.17.0-alpine@sha256:fc3e945f920b7e3000cd1af86c4ae406ec70c72f328b667baf0f3a8910d69eed
ARG CADDY_IMAGE=public.ecr.aws/docker/library/caddy:2.11.7-alpine@sha256:e70b164da81ef698b3ad19af799ea6086ce6d9e48ed4079eb9fe26f6fbf14ee5
ARG GO_IMAGE=public.ecr.aws/docker/library/golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18

FROM ${NODE_IMAGE} AS build
WORKDIR /src/Frontend
COPY Frontend/package.json Frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY Frontend/ ./
# the console has no mock mode: same-origin /v1 (Caddy proxies it to the API)
ENV VITE_API_URL= VITE_APP_ENV=prod
# the build fails here if a mock or demo artefact (MSW worker, mock-idp chunk, demo logins) ever finds its way back into the bundle
RUN rm -f .env .env.local .env.*.local && npm run build && node scripts/check-prod-bundle.mjs dist && find dist -name '*.map' -delete
# the licence text of every production package, next to the console (the build stops if a package has none): served at /THIRD_PARTY_LICENSES_JS.txt
RUN node scripts/collect-licences.mjs dist/THIRD_PARTY_LICENSES_JS.txt
COPY deploy/prod/web/postbuild.mjs /tmp/postbuild.mjs
RUN node /tmp/postbuild.mjs dist /tmp/csp.caddy

# Caddy built from source (what xcaddy does) with a current Go toolchain: the official 2.11.7 binary is built with Go 1.26.8
# and older x/net / go-jose modules that trivy flags HIGH. Same Caddy version and standard modules; only the toolchain and
# the patched dependencies differ. Bump CADDY_VERSION / the go get lines when trivy reports new findings.
FROM ${GO_IMAGE} AS caddybin
ARG CADDY_VERSION=v2.11.7
WORKDIR /src/caddy
RUN printf 'package main\n\nimport (\n\tcaddycmd "github.com/caddyserver/caddy/v2/cmd"\n\t_ "github.com/caddyserver/caddy/v2/modules/standard"\n)\n\nfunc main() { caddycmd.Main() }\n' > main.go \
 && go mod init triagepilot/caddy \
 && go get github.com/caddyserver/caddy/v2@${CADDY_VERSION} \
 && go get golang.org/x/net@v0.62.0 github.com/go-jose/go-jose/v4@v4.1.6 \
 && go mod tidy \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /tmp/caddy . \
 && /tmp/caddy version

FROM ${CADDY_IMAGE}
# non-root: Caddy listens on 8080/8443 inside the container (host ports are mapped by compose). Our binary has no file
# capability (the image's own binary does, which exec refuses under cap_drop ALL + no-new-privileges).
COPY --from=caddybin /tmp/caddy /usr/bin/caddy
RUN apk upgrade --no-cache && addgroup -S -g 10003 caddy && adduser -S -D -H -u 10003 -G caddy caddy \
 && mkdir -p /data /config /srv && chown -R caddy:caddy /data /config
COPY --from=build /src/Frontend/dist /srv
# the licence notices the console's About view shows (a static file: no API call); the build fails here if the file is missing
COPY THIRD_PARTY_NOTICES.txt /srv/THIRD_PARTY_NOTICES.txt
COPY --from=build /tmp/csp.caddy /etc/caddy/csp.caddy
COPY deploy/prod/caddy/Caddyfile /etc/caddy/Caddyfile
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
USER caddy
EXPOSE 8080 8443 2020
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD wget -qO- http://127.0.0.1:2020/health >/dev/null || exit 1
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
