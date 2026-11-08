# Egress allowlist gateway image (same template + renderer as the dev compose, which installs python at start instead).
# Prebuilt so the prod gateway needs no package download at run time and can run on a read-only root filesystem:
# the config is rendered into a tmpfs at start, nginx's temp/pid paths point at tmpfs too.
ARG NGINX_IMAGE=public.ecr.aws/docker/library/nginx:1.30.6-alpine@sha256:583b7f2fce1cdb8da5ad5c39ebd3c33b98b87d493190e548bdee1fa8c619c311
FROM ${NGINX_IMAGE}
RUN apk upgrade --no-cache && apk add --no-cache python3 \
 && rm -f /etc/nginx/conf.d/default.conf
COPY deploy/prod/egress/nginx.conf.template deploy/prod/egress/render.py /templates/
# nginx master needs root only to drop to the `nginx` worker user; compose drops every other capability.
# /var/log/egress: when a volume is mounted there the SNI access log is also written to sni.log (for the agent collector); a size-based rotation runs in the background
# (sni.log -> sni.log.1 above 10 MB, then nginx reopens its files), so the file never grows without bound. No volume mounted = no file log.
RUN mkdir -p /var/log/egress
ENTRYPOINT ["/bin/sh", "-c", "python3 /templates/render.py /templates/nginx.conf.template /tmp/nginx.conf || exit 1; (while sleep 30; do f=/var/log/egress/sni.log; if [ -f $f ] && [ $(stat -c %s $f) -gt ${TP_EGRESS_LOG_MAX_BYTES:-10485760} ]; then mv -f $f $f.1 && kill -USR1 $(cat /tmp/nginx.pid); fi; done) & exec nginx -c /tmp/nginx.conf -g 'daemon off; pid /tmp/nginx.pid;'"]
