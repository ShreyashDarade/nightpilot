# Backup / restore tooling: pg_dump 16, age (encryption), MinIO client (S3), busybox httpd (metrics for Prometheus).
ARG POSTGRES_IMAGE=public.ecr.aws/docker/library/postgres:16.10-alpine
FROM ${POSTGRES_IMAGE}
RUN apk add --no-cache age minio-client busybox-extras ca-certificates \
 && ln -s /usr/bin/mcli /usr/local/bin/mc \
 && adduser -S -D -H -u 10004 backup
COPY deploy/prod/backup/backup.sh deploy/prod/backup/loop.sh deploy/prod/backup/manifest.sql deploy/prod/backup/restore_verify.sh deploy/prod/backup/minio_setup.sh /usr/local/bin/
RUN chmod 0755 /usr/local/bin/*.sh
USER backup
ENV HOME=/tmp MC_CONFIG_DIR=/tmp/.mc
ENTRYPOINT []
CMD ["/usr/local/bin/loop.sh"]
