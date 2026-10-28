#!/bin/sh
# One-shot: buckets, least-privilege service accounts and policies on the S3 stand-in (MinIO). Idempotent.
#   tp-backups : database backups (versioned). User tp-backup: read/write/delete here only (delete = retention).
#   tp-audit   : external audit sink (object lock enabled, versioned). User tp-app: put/get/list, never delete.
#   tp-exports : tenant data exports and report files. User tp-app: read/write/delete.
set -eu
ROOT_PW=$(cat "${MINIO_ROOT_PASSWORD_FILE:?}")
export MC_HOST_root="http://${MINIO_ROOT_USER:?}:${ROOT_PW}@${TP_S3_HOST:-minio:9000}"
for i in $(seq 1 60); do mc ready root >/dev/null 2>&1 && break; sleep 1; done

mc mb --ignore-existing root/tp-backups >/dev/null
mc version enable root/tp-backups >/dev/null
mc ls root/tp-audit >/dev/null 2>&1 || mc mb --with-lock root/tp-audit >/dev/null
mc mb --ignore-existing root/tp-exports >/dev/null

P=/tmp/policies; mkdir -p "$P"
cat > "$P/tp-backup.json" <<'JSON'
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:ListBucket","s3:GetBucketLocation","s3:ListBucketVersions"],"Resource":["arn:aws:s3:::tp-backups"]},
 {"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:DeleteObject"],"Resource":["arn:aws:s3:::tp-backups/*"]}]}
JSON
cat > "$P/tp-app.json" <<'JSON'
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":["arn:aws:s3:::tp-audit","arn:aws:s3:::tp-exports"]},
 {"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":["arn:aws:s3:::tp-audit/*"]},
 {"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:DeleteObject"],"Resource":["arn:aws:s3:::tp-exports/*"]}]}
JSON
add_user() {  # add_user NAME SECRET_FILE POLICY
  secret=$(cat "$2")
  mc admin user add root "$1" "$secret" >/dev/null
  mc admin policy create root "$3" "$P/$3.json" >/dev/null 2>&1 || mc admin policy create root "$3" "$P/$3.json" >/dev/null
  mc admin policy attach root "$3" --user "$1" >/dev/null 2>&1 || true   # already attached is fine
}
add_user tp-backup "${TP_MINIO_BACKUP_SECRET_FILE:?}" tp-backup
add_user tp-app "${TP_MINIO_APP_SECRET_FILE:?}" tp-app
echo "minio ready: buckets tp-backups (versioned), tp-audit (object lock), tp-exports; users tp-backup, tp-app"
