#!/bin/bash
# Lab only. Licence scan of the 7 product images with Trivy (package licences: OS packages from dpkg/apk metadata, Python/Go/npm packages from their metadata) and a list of every
# package whose licence is NOT permissive (GPL / LGPL / AGPL / SSPL / MPL and friends / unknown), with the package and the image.
#
#   bash deploy/scan/license_scan.sh [tag]            # default tag: the tag of the running tp-prod-api-1
#   FULL=1 bash deploy/scan/license_scan.sh r3-abc    # also --license-full: reads licence texts from files in the image (much slower; finds licences that the metadata does not name)
#   IMAGES="tp-prod-api tp-prod-web" bash ...         # a subset
#   REPORT_ONLY=1 bash deploy/scan/license_scan.sh r3-abc   # rebuild the report from the saved license-<image>_<tag>.json files (no scan, no Docker)
#
# Run inside the WSL docker distro WITH THE MACHINE LOCK (Trivy reads every layer; a minute or two per image). Output: deploy/prod/out/security/license-scan-<tag>.txt (the report),
# license-<image>_<tag>.json (Trivy's raw result per image, kept as evidence) and license-scan-<tag>.log.
# The Trivy image and DB mirrors are the same pinned ones Security/scanners/run_all.sh uses. Nothing is changed in any image or container.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$R/deploy/prod/out/security"; mkdir -p "$OUT"
TAG=${1:-$(docker inspect tp-prod-api-1 --format '{{.Config.Image}}' 2>/dev/null | sed 's/.*://')}
[ -n "$TAG" ] || { echo "no tag given and tp-prod-api-1 is not running" >&2; exit 2; }
IMAGES=${IMAGES:-"tp-prod-api tp-prod-worker tp-prod-web tp-prod-egress tp-prod-postgres tp-prod-backup tp-prod-pdf"}
TRIVY_IMG=${TRIVY_IMG:-ghcr.io/aquasecurity/trivy:0.64.1}
DB_REPO=${TRIVY_DB_REPOSITORY:-public.ecr.aws/aquasecurity/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2}
JAVA_DB_REPO=${TRIVY_JAVA_DB_REPOSITORY:-public.ecr.aws/aquasecurity/trivy-java-db:1,ghcr.io/aquasecurity/trivy-java-db:1}
LOG="$OUT/license-scan-$TAG.log"; REPORT="$OUT/license-scan-$TAG.txt"
say() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$LOG"; }
: > "$LOG"
say "licence scan: tag $TAG, images [$IMAGES], FULL=${FULL:-0}; load $(cut -d' ' -f1 /proc/loadavg); C: free $(df -BG /mnt/c | tail -1 | awk '{print $4}')"
done_list=""
for img in $IMAGES; do
  ref="$img:$TAG"; f="$OUT/license-${img}_${TAG}.json"
  if [ -n "${REPORT_ONLY:-}" ]; then [ -s "$f" ] && done_list="$done_list $img"; continue; fi
  if ! docker image inspect "$ref" >/dev/null 2>&1; then say "$ref: image does not exist locally (skipped, NOT scanned)"; continue; fi
  say "scanning $ref"
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v tp-trivy-cache:/root/.cache/ "$TRIVY_IMG" \
    image --quiet --scanners license ${FULL:+--license-full} --db-repository "$DB_REPO" --java-db-repository "$JAVA_DB_REPO" \
    --timeout 30m --format json "$ref" > "$f" 2> "$f.err"
  rc=$?
  if [ $rc != 0 ] || [ ! -s "$f" ]; then say "$ref: TRIVY FAILED (exit $rc): $(tail -3 "$f.err" | tr '\n' ' ' | cut -c1-240)"; rm -f "$f"; continue; fi
  done_list="$done_list $img"; say "$ref: done ($(du -k "$f" | cut -f1) KB json)"
done
python3 - "$OUT" "$TAG" "$REPORT" "$done_list" "${FULL:-0}" <<'PYEOF'
import json, re, sys
from collections import defaultdict
out, tag, report, done, full = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].split(), sys.argv[5]
# A licence is PERMISSIVE when every SPDX id in its expression is in this list. Everything else is listed, with a class.
PERMISSIVE = {"MIT", "MIT-0", "MIT-CMU", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "BSD-4-CLAUSE", "BSD-2-CLAUSE-FREEBSD", "0BSD", "ISC", "APACHE-2.0", "APACHE-1.1", "PSF-2.0", "PYTHON-2.0",
              "ZLIB", "UNLICENSE", "CC0-1.0", "BSL-1.0", "OPENSSL", "SSLEAY", "X11", "CURL", "PUBLIC-DOMAIN", "HPND", "BLUEOAK-1.0.0", "WTFPL", "NCSA", "ZPL-2.1", "UPL-1.0",
              "LIBPNG-2.0", "BZIP2-1.0.6", "BZIP2-1.0.5", "UNICODE-DFS-2016", "UNICODE-3.0", "FTL", "OFL-1.1", "PYTHON-2.0.1", "CC-BY-4.0", "CC-BY-3.0", "ICU", "ISC-LIKE", "MIT-LIKE"}
def klass(spdx: str) -> str:
    u = spdx.upper()
    if re.search(r"AGPL", u): return "AGPL (network copyleft)"
    if "SSPL" in u: return "SSPL (network copyleft)"
    if re.search(r"(^|[^L])GPL", u): return "GPL (copyleft)"
    if "LGPL" in u: return "LGPL (weak copyleft)"
    if re.search(r"MPL|EPL|CDDL|EUPL|OSL|CPL|RPL|APSL|SPL", u): return "weak copyleft (file level)"
    if re.search(r"BUSL|ELASTIC|COMMONS-CLAUSE|CC-BY-NC|PROPRIETARY|CUSTOM|NON-?COMMERCIAL", u): return "restricted / non-open"
    if u in ("", "UNKNOWN", "NOASSERTION", "NONE"): return "UNKNOWN"
    return "UNCLASSIFIED (not on the permissive list; read it)"
def permissive(expr: str) -> bool:
    ids = [t for t in re.split(r"\s+(?:AND|OR|WITH)\s+|[()]|\s+", expr.upper()) if t]
    ids = [t for t in ids if t not in ("AND", "OR", "WITH")]
    return bool(ids) and all(t in PERMISSIVE for t in ids)
rows = defaultdict(set)      # (class, licence) -> {(image, package, target)}
lang = defaultdict(set)      # (image, package) -> {licence}: non-permissive packages that are NOT operating-system packages (Python, Go, npm)
os_n = {}                    # image -> number of OS package entries that are non-permissive
totals = {}
for img in done:
    d = json.load(open(f"{out}/license-{img}_{tag}.json", encoding="utf-8"))
    n = 0
    for res in d.get("Results") or []:
        for lic in res.get("Licenses") or []:
            n += 1
            name = (lic.get("Name") or "").strip() or "UNKNOWN"
            if permissive(name):
                continue
            # an OR expression with a permissive alternative is a choice, not a restriction: still listed, marked
            rows[(klass(name), name)].add((img, lic.get("PkgName") or lic.get("FilePath") or "?", res.get("Class") or res.get("Type") or ""))
            if "OS Packages" in (res.get("Target") or ""):
                os_n[img] = os_n.get(img, 0) + 1
            else:
                lang[(img, lic.get("PkgName") or lic.get("FilePath") or "?")].add(name)
    totals[img] = n
lines = [f"LICENCE SCAN of the product images, tag {tag}. Tool: Trivy 0.64.1 --scanners license{' --license-full' if full == '1' else ' (package metadata only, no file text scan)'}.",
         "Scanned: " + (", ".join(f"{i} ({totals[i]} licence entries)" for i in done) or "NOTHING"),
         "Listed below: every licence that is not on the permissive list (MIT, BSD, Apache-2.0, ISC, PSF, zlib, Unlicense, CC0, BSL-1.0, ...). Class = the SPDX family.",
         "Read this as a package inventory, NOT as legal advice: a Linux base image always carries GPL/LGPL OS packages (bash, coreutils, glibc, ...) that are shipped as separate programs; the",
         "question for a release is which of them are linked into or distributed with the product's own code, and whether the notices are kept. Package licence metadata can be wrong or missing.", ""]
head = ["HEADLINE (read this first)",
        "1. Network copyleft (AGPL / SSPL): " + ("; ".join(f"{k[1]}: {pk} in {im}" for k in rows if k[0].startswith(("AGPL", "SSPL")) for im, pk, _ in sorted(rows[k])) or "none"),
        "2. Language packages (Python / Go / npm) that are not permissive, per image (the code that is linked into the product):"]
by_pkg = defaultdict(lambda: defaultdict(set))
for (im, pk), names in sorted(lang.items()):
    by_pkg[(pk, tuple(sorted(names)))][0].add(im)
for (pk, names), v in sorted(by_pkg.items()):
    head.append(f"     {pk}: {' ; '.join(names)}  [{', '.join(sorted(v[0]))}]")
if not by_pkg:
    head.append("     none")
head += ["3. Operating-system packages (Debian/Alpine, shipped as separate programs and libraries by the base image) with a non-permissive licence entry: " + ", ".join(f"{i} {n}" for i, n in sorted(os_n.items())),
         "   (the OS count is NOT a count of GPL programs: Trivy reads the distribution's copyright file, which lists EVERY licence found anywhere in the source package, e.g. libssl3t64 is listed with GPL-1.0 because",
         "   of perl build scripts in the OpenSSL source tree; the library itself is Apache-2.0. Treat section 3 as a notice inventory, not as a finding per package.)", ""]
notes = []
if any(pk == "pyphen" for (_, pk) in lang):
    notes.append("   pyphen (WeasyPrint's hyphenation, pdf image) is tri-licensed GPL-2.0+ / LGPL-2.0+ / MPL-1.1; this product uses it under its MPL / LGPL option (decided 2026-11-09).")
if any(pk in ("liblzma5", "xz-utils") for imgs in rows.values() for (_, pk, _) in imgs):
    notes.append("   liblzma5 / xz-utils show licence \"none\": a gap in the Debian package metadata, not a finding (xz-utils is public domain / 0BSD for the library).")
if notes:
    head += ["NOTES"] + notes + [""]
lines[5:5] = head
order = ["AGPL (network copyleft)", "SSPL (network copyleft)", "restricted / non-open", "GPL (copyleft)", "UNKNOWN", "LGPL (weak copyleft)", "weak copyleft (file level)", "UNCLASSIFIED (not on the permissive list; read it)"]
for cls in order:
    sect = sorted(k for k in rows if k[0] == cls)
    n = sum(len(rows[k]) for k in sect)
    lines.append(f"== {cls}: {n} package/image entries")
    for k in sect:
        by_img = defaultdict(list)
        for img, pkg, tgt in sorted(rows[k]): by_img[img].append(pkg)
        for img, pkgs in by_img.items():
            lines.append(f"  {k[1]}  |  {img}:{tag}  |  {len(pkgs)} pkg: " + ", ".join(sorted(set(pkgs))[:40]) + (" ..." if len(set(pkgs)) > 40 else ""))
    lines.append("")
open(report, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("\n".join(lines[:60]))
PYEOF
say "done; report $REPORT"
