#!/bin/sh
# Item 32: sign every stack image with cosign and attach build provenance, in a LOCAL registry (no external registry, no OIDC: a generated
# key pair), then VERIFY. Prints "COSIGN VERIFY: PASS" only when every image's signature and provenance attestation verify.
#   sh Security/scan/sign_verify.sh            # inside the WSL docker distro
# Registry: a throwaway `registry:2` container named tp-scan-registry on a private network, removed at the end (only things this script made).
# Keys: deploy/prod/out/security/cosign/cosign.key (password from the environment, default is a local-only value) + cosign.pub. Both git-ignored.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT="$ROOT/deploy/prod/out/security/cosign"; mkdir -p "$OUT"
TAG=${TP_IMAGE_TAG:-restructure}
IMAGES=${SCAN_IMAGES:-"tp-prod-api tp-prod-worker tp-prod-web tp-prod-egress tp-prod-postgres tp-prod-backup tp-prod-pdf"}
COSIGN=${COSIGN_IMG:-ghcr.io/sigstore/cosign/cosign:v2.5.3}
NET=tp-scan-net; REG=tp-scan-registry; RHOST=$REG:5000
export COSIGN_PASSWORD=${COSIGN_PASSWORD:-local-scan-only}
fails=0
cleanup() { docker rm -f "$REG" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
docker network create "$NET" >/dev/null 2>&1 || true
docker rm -f "$REG" >/dev/null 2>&1
docker run -d --name "$REG" --network "$NET" -p 127.0.0.1:${SCAN_REGISTRY_PORT:-5001}:5000 registry:2 >/dev/null || { echo "- FAIL: cannot start the local registry"; exit 1; }
sleep 3
cs() { docker run --rm --network "$NET" -e COSIGN_PASSWORD -e COSIGN_YES=true -v "$OUT:/k" -v /var/run/docker.sock:/var/run/docker.sock "$COSIGN" "$@"; }
[ -s "$OUT/cosign.pub" ] || (cd "$OUT" && docker run --rm -e COSIGN_PASSWORD -v "$OUT:/k" -w /k "$COSIGN" generate-key-pair >/dev/null 2>&1; true)
[ -s "$OUT/cosign.pub" ] || { echo "- FAIL: no cosign key pair"; exit 1; }
for im in $IMAGES; do
  src="$im:$TAG"; loc="localhost:${SCAN_REGISTRY_PORT:-5001}/$im:$TAG"
  docker tag "$src" "$loc"
  if ! docker push -q "$loc" >/dev/null 2>"$OUT/$im.push.err"; then   # the daemon may push plain HTTP to loopback only
    echo "- FAIL: push $im ($(tail -1 "$OUT/$im.push.err"))"; fails=$((fails + 1)); continue
  fi
  digest=$(docker inspect -f '{{index .RepoDigests 0}}' "$loc" 2>/dev/null | sed 's/.*@//')
  ref="$RHOST/$im@$digest"
  printf '{"builder":"tp-scan/run_all","image":"%s","source":"git:%s","built_at":"%s"}\n' "$src" "$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$OUT/$im.provenance.json"
  cs sign --key /k/cosign.key --allow-insecure-registry --tlog-upload=false "$ref" >"$OUT/$im.sign.log" 2>&1 || { echo "- FAIL: sign $im"; fails=$((fails + 1)); continue; }
  cs attest --key /k/cosign.key --allow-insecure-registry --tlog-upload=false --type slsaprovenance --predicate "/k/$im.provenance.json" "$ref" >"$OUT/$im.attest.log" 2>&1 || { echo "- FAIL: attest $im"; fails=$((fails + 1)); continue; }
  if cs verify --key /k/cosign.pub --allow-insecure-registry --insecure-ignore-tlog "$ref" >"$OUT/$im.verify.log" 2>&1 \
     && cs verify-attestation --key /k/cosign.pub --type slsaprovenance --allow-insecure-registry --insecure-ignore-tlog "$ref" >"$OUT/$im.verify-att.log" 2>&1; then
    echo "- $im: signed, provenance attached, verify OK ($digest)"
  else
    echo "- FAIL: verify $im"; fails=$((fails + 1))
  fi
done
[ $fails = 0 ] && echo "COSIGN VERIFY: PASS" || echo "COSIGN VERIFY: FAIL ($fails)"
exit $fails
