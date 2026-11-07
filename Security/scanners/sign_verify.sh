#!/bin/sh
# Item 32: sign every stack image with cosign and attach build provenance, in a LOCAL registry (no external registry, no OIDC: a generated
# key pair), then VERIFY. Prints "COSIGN VERIFY: PASS" only when every image's signature and provenance attestation verify.
#   sh Security/scanners/sign_verify.sh            # inside the WSL docker distro
# Registry: a throwaway `registry:2` container named tp-scan-registry on a private network, removed at the end (only things this script made).
# Keys: deploy/prod/out/security/cosign/cosign.key (password from the environment, default is a local-only value) + cosign.pub. Both git-ignored.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(d=$(cd "$(dirname "$0")" && pwd); while [ "$d" != "/" ] && ! { [ -f "$d/pyproject.toml" ] && [ -f "$d/uv.lock" ]; }; do d=$(dirname "$d"); done; echo "$d")
[ -f "$ROOT/uv.lock" ] || { echo "repository root not found" >&2; exit 2; }
OUT="$ROOT/deploy/prod/out/security/cosign"; mkdir -p "$OUT"
TAG=${TP_IMAGE_TAG:-r3-ea8208f}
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
# host network + a localhost reference: go-containerregistry talks plain HTTP to localhost (cosign 2.5.3 `verify` ignores --allow-http-registry for a named host)
cs() { docker run --rm --network host -e COSIGN_PASSWORD -e COSIGN_YES=true -v "$OUT:/k" -v /var/run/docker.sock:/var/run/docker.sock "$COSIGN" "$@"; }
[ -s "$OUT/cosign.pub" ] || (cd "$OUT" && docker run --rm -e COSIGN_PASSWORD -v "$OUT:/k" -w /k "$COSIGN" generate-key-pair >/dev/null 2>&1; true)
[ -s "$OUT/cosign.pub" ] || { echo "- FAIL: no cosign key pair"; exit 1; }
for im in $IMAGES; do
  src="$im:$TAG"; loc="localhost:${SCAN_REGISTRY_PORT:-5001}/$im:$TAG"
  docker tag "$src" "$loc"
  if ! docker push -q "$loc" >/dev/null 2>"$OUT/$im.push.err"; then   # the daemon may push plain HTTP to loopback only
    echo "- FAIL: push $im ($(tail -1 "$OUT/$im.push.err"))"; fails=$((fails + 1)); continue
  fi
  digest=$(docker inspect -f '{{index .RepoDigests 0}}' "$loc" 2>/dev/null | sed 's/.*@//')
  ref="localhost:${SCAN_REGISTRY_PORT:-5001}/$im@$digest"
  # SLSA provenance v0.2 predicate (what `cosign attest --type slsaprovenance` requires: buildType, builder.id, invocation, materials, metadata)
  head=$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown); dirty=false
  [ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null | head -1)" ] && dirty=true
  imgid=$(docker inspect -f '{{.Id}}' "$src" 2>/dev/null)
  printf '{"buildType":"https://github.com/triagepilot/scan/docker-compose-build@v1","builder":{"id":"tp-scan/sign_verify.sh"},"invocation":{"configSource":{"uri":"git+local:///repo","digest":{"sha1":"%s"},"entryPoint":"deploy/prod/docker-compose.yml"},"parameters":{"image":"%s","image_id":"%s","git_tree_dirty_at_signing":%s}},"metadata":{"buildInvocationId":"%s","buildFinishedOn":"%s","completeness":{"parameters":true,"environment":false,"materials":false},"reproducible":false},"materials":[{"uri":"git+local:///repo","digest":{"sha1":"%s"}}]}\n' "$head" "$src" "$imgid" "$dirty" "$im-$(date -u +%s)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$head" > "$OUT/$im.provenance.json"
  cs sign --key /k/cosign.key --allow-http-registry --tlog-upload=false "$ref" >"$OUT/$im.sign.log" 2>&1 || { echo "- FAIL: sign $im"; fails=$((fails + 1)); continue; }
  cs attest --key /k/cosign.key --allow-http-registry --tlog-upload=false --type slsaprovenance --predicate "/k/$im.provenance.json" "$ref" >"$OUT/$im.attest.log" 2>&1 || { echo "- FAIL: attest $im"; fails=$((fails + 1)); continue; }
  if cs verify --key /k/cosign.pub --allow-http-registry --insecure-ignore-tlog "$ref" >"$OUT/$im.verify.log" 2>&1 \
     && cs verify-attestation --key /k/cosign.pub --type slsaprovenance --allow-http-registry --insecure-ignore-tlog "$ref" >"$OUT/$im.verify-att.log" 2>&1; then
    echo "- $im: signed, provenance attached, verify OK ($digest)"
  else
    echo "- FAIL: verify $im"; fails=$((fails + 1))
  fi
done
# negative control: the same image must NOT verify with a key that did not sign it (proves `verify` discriminates, rather than always answering yes)
first=${IMAGES%% *}
if [ -n "$first" ] && [ -n "${digest:-}" ]; then
  mkdir -p "$OUT/neg" && (cd "$OUT/neg" && docker run --rm -e COSIGN_PASSWORD -v "$OUT/neg:/k" -w /k "$COSIGN" generate-key-pair >/dev/null 2>&1; true)
  if docker run --rm --network host -e COSIGN_PASSWORD -v "$OUT/neg:/k" "$COSIGN" verify --key /k/cosign.pub --allow-http-registry --insecure-ignore-tlog "localhost:${SCAN_REGISTRY_PORT:-5001}/$im@$digest" >"$OUT/negative-control.log" 2>&1; then
    echo "- FAIL: negative control: an unrelated key verified the signature"; fails=$((fails + 1))
  else
    echo "- negative control OK: an unrelated key does not verify $im ($(grep -m1 -oE 'no matching signatures|[a-z ]*signature[a-z ]*' "$OUT/negative-control.log" | head -1))"
  fi
fi
[ $fails = 0 ] && echo "COSIGN VERIFY: PASS" || echo "COSIGN VERIFY: FAIL ($fails)"
exit $fails
