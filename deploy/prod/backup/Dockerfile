# Backup / restore tooling: pg_dump 16, age (encryption), rclone (MIT, S3 client), busybox httpd (metrics for Prometheus).
# rclone replaced the MinIO client (AGPL-3.0) on 2026-11-08: nothing in this image is network copyleft. The MinIO bucket/user setup (MinIO admin API) runs from the upstream mc image, see minio-setup in the compose file.
ARG POSTGRES_IMAGE=public.ecr.aws/docker/library/postgres:16.15-alpine3.24@sha256:aa6cb33cf4c19c765cefcf48d96176258800870a9a1e930ad126200f9d825139
FROM ${POSTGRES_IMAGE}
RUN apk upgrade --no-cache && apk add --no-cache age rclone=1.75.2-r0 busybox-extras ca-certificates \
 && rm -f /usr/local/bin/gosu \
 && adduser -S -D -H -u 10004 backup
# (gosu, inherited from the postgres base, is never used here: these containers run as non-root users)
COPY deploy/prod/backup/backup.sh deploy/prod/backup/loop.sh deploy/prod/backup/manifest.sql deploy/prod/backup/restore_verify.sh /usr/local/bin/
RUN chmod 0755 /usr/local/bin/*.sh
USER backup
ENV HOME=/tmp
ENTRYPOINT []
CMD ["/usr/local/bin/loop.sh"]
