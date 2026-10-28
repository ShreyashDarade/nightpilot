# Prod edge image: the built React console (static) served by Caddy, which also terminates TLS and proxies /v1 to the API.
# Build context = repo root:  docker build -f deploy/prod/web/Dockerfile .
# Base images come from the ECR Public mirror of the Docker official images (pinned; no Docker Hub rate limit).
ARG NODE_IMAGE=public.ecr.aws/docker/library/node:22.17.0-alpine
ARG CADDY_IMAGE=public.ecr.aws/docker/library/caddy:2.10.2-alpine

FROM ${NODE_IMAGE} AS build
WORKDIR /src/apps/web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY apps/web/ ./
COPY packages/schemas/fixtures /src/packages/schemas/fixtures
# real API, same origin (Caddy proxies /v1); never the MSW mocks in a prod build
ENV VITE_USE_MOCKS=false VITE_API_URL= VITE_APP_ENV=prod
RUN rm -f .env .env.local .env.*.local && npm run build && find dist -name '*.map' -delete
COPY deploy/prod/web/postbuild.mjs /tmp/postbuild.mjs
RUN node /tmp/postbuild.mjs dist /tmp/csp.caddy

FROM ${CADDY_IMAGE}
# non-root: Caddy listens on 8080/8443 inside the container (host ports are mapped by compose)
# the upstream binary carries cap_net_bind_service as a FILE capability; we bind only >1024 and run with cap_drop ALL +
# no-new-privileges, under which exec of a file-capability binary is refused, so strip it.
RUN apk add --no-cache libcap && setcap -r /usr/bin/caddy && apk del libcap  && addgroup -S -g 10003 caddy && adduser -S -D -H -u 10003 -G caddy caddy \
 && mkdir -p /data /config /srv && chown -R caddy:caddy /data /config
COPY --from=build /src/apps/web/dist /srv
COPY --from=build /tmp/csp.caddy /etc/caddy/csp.caddy
COPY deploy/prod/caddy/Caddyfile /etc/caddy/Caddyfile
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/config
USER caddy
EXPOSE 8080 8443 2020
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD wget -qO- http://127.0.0.1:2020/health >/dev/null || exit 1
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
