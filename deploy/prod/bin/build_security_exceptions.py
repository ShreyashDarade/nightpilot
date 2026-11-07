"""Builds Security/exceptions/register.json (release gate 2: documented acceptance of every open CRITICAL/HIGH finding).

    python deploy/prod/bin/build_security_exceptions.py deploy/prod/out/trivy-final        # trivy JSON reports (one per image)
    python deploy/prod/bin/build_security_exceptions.py deploy/prod/out/trivy-final --check # exit 1 if a finding has no analysis

Every HIGH/CRITICAL finding with no released fix (or a confirmed false positive) gets one entry per CVE and package, with the
images it is in, whether the vulnerable code is reachable in OUR runtime, the mitigation, and a review date. The analysis is
curated per package below (PACKAGES); a package without an analysis fails --check, so a new finding can never be silently
accepted. Findings that HAVE a fix are not accepted here: they must be fixed by rebuilding.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import sys
from datetime import date, timedelta

TODAY = date(2026, 11, 7)
# HIGH findings are reviewed every 30 days, a CRITICAL every 14 days (the stricter policy stays for CRITICALs)
REVIEW_HIGH = (TODAY + timedelta(days=30)).isoformat()
REVIEW_CRITICAL = (TODAY + timedelta(days=14)).isoformat()

CONTAINMENT = ("non-root, read-only root filesystem, cap_drop ALL, no-new-privileges, resource limits; reachable only on "
               "internal Docker networks")
UTIL_LINUX = {
    "reachable": False,
    "analysis": "Essential Debian base-system package (util-linux family). The vulnerable code is in command-line tools and "
                "libraries for mounting, filesystem probing, terminal login and table formatting. No service in our images "
                "invokes these tools; no shell is exposed; mount needs CAP_SYS_ADMIN, which every container drops.",
    "mitigation": CONTAINMENT + ". Rebuild picks up the Debian security update when released (weekly CI scan).",
}
NCURSES = {
    "reachable": False,
    "analysis": "Terminal-handling library and terminfo data. Services run without a TTY and never parse terminfo input from "
                "users; nothing in the request path uses curses.",
    "mitigation": CONTAINMENT + ".",
}
PERL = {
    "reachable": False,
    "analysis": "perl-base is Essential in Debian; the interpreter is not used by any service at run time (Python / Postgres "
                "processes only) and no user input reaches a Perl script.",
    "mitigation": CONTAINMENT + ".",
}
SYSTEMD = {
    "reachable": False,
    "analysis": "systemd libraries/binaries pulled in as dependencies; containers do not run systemd (PID 1 is the service or "
                "tini/s6), there is no D-Bus system bus and no udev.",
    "mitigation": CONTAINMENT + ".",
}
PACKAGES: dict[str, dict] = {
    **{p: UTIL_LINUX for p in ("bsdutils", "libblkid1", "libmount1", "libsmartcols1", "libuuid1", "mount", "util-linux",
                               "liblastlog2-2", "login", "libacl1")},
    **{p: NCURSES for p in ("libncursesw6", "libtinfo6", "ncurses-base", "ncurses-bin")},
    **{p: PERL for p in ("perl-base", "perl", "libperl5.40", "perl-modules-5.40")},
    **{p: SYSTEMD for p in ("libsystemd0", "libudev1", "systemd", "systemd-sysv", "libpam-systemd", "libsystemd-shared")},
    "libxml2": {
        "reachable": False,
        "analysis": "postgres: libxml2 backs the SQL XML type and functions (xmlparse, xpath, ...); the schema and the application "
                    "use none of them (checked: no xml/xpath in migrations or code), every query is parameterised, and the "
                    "runtime role cannot create functions. (The PDF renderer no longer contains libxml2: it is WeasyPrint, not a browser.)",
        "mitigation": CONTAINMENT + ".",
    },
    "postgresql-16-pgvector": {
        "reachable": False,
        "analysis": "The out-of-bounds write is in the IVFFlat index build. The schema has no IVFFlat (or HNSW) index, and only the "
                    "schema-owner role used by migrations can create indexes; the runtime role (triagepilot_app) cannot.",
        "mitigation": "Code review gate: a migration that adds an IVFFlat index must wait for the pgvector fix. " + CONTAINMENT + ".",
    },
    "libexpat1": {
        "reachable": False,
        "analysis": "Expat is linked only by Fontconfig in the PDF render image (libfontconfig.so.1 -> libexpat.so.1; checked by scanning every file "
                    "of the image for the library name), where it parses the static /etc/fonts configuration shipped in the image, never a "
                    "document or request. The PDF service's HTML parser is pure Python (tinyhtml5), not Expat. The api, worker and postgres "
                    "images do not link libexpat.so.1 at all.",
        "mitigation": CONTAINMENT + "; the render network is internal and shared only with the API; every render is a forked child with a wall-clock kill. "
                      "Rebuild picks up the Debian security update when released (weekly CI scan).",
    },
    "libsqlite3-0": {
        "reachable": False,
        "analysis": "The findings are in FTS5 and in session changesets, both needing an SQLite database file to be opened. Production never opens one: "
                    "prod_config.py:130 refuses any database URL that is not postgresql, so the API and worker run on PostgreSQL only. The library is "
                    "linked by Python's _sqlite3 module (present in the python images, not imported by the PDF service: sys.modules after a render "
                    "shows no sqlite3) and by liblastlog2 (util-linux `login`, not run). The postgres image only has it via liblastlog2.",
        "mitigation": CONTAINMENT + ". Rebuild picks up the Debian security update when released (weekly CI scan).",
    },
    "zlib1g": {
        "reachable": False,
        "analysis": "CVE-2026-85091 is a heap overflow in gz_vacate(), which is part of zlib's gzFile API (gzopen/gzdopen/gzwrite/gzread/...). Python's zlib "
                    "module and gzip module do not call that API (they use deflate/inflate streams), and a scan of every file in the api, worker, "
                    "postgres and pdf images for the gz* symbols finds only: Python's tarfile.py (its own method name, not zlib's), dpkg-deb and "
                    "libapt-pkg (package tooling, not run), libxml2 (postgres: XML functions unused, see libxml2), pg_receivewal/pg_recvlogical "
                    "(client tools, not run) and Perl's Compress::Zlib (Perl not used). LIMIT OF THIS EVIDENCE: it is a static search by symbol name "
                    "and a reading of how the services call zlib, not a proof that no path reaches gz_vacate, and it was not tested by exploiting it.",
        "mitigation": CONTAINMENT + ". Rebuild picks up the Debian security update when released (weekly CI scan); review again at review_by.",
    },
    "github.com/go-jose/go-jose/v3": {
        "reachable": False,
        "analysis": "Pulled into Caddy by its ACME/smallstep dependencies. The DoS needs an attacker-supplied JWK with RSA keys; "
                    "Caddy parses JWKs only from the ACME CA it is configured to use (Let's Encrypt / its own local CA). No client "
                    "request is parsed as a JWK.",
        "mitigation": "Caddy is rebuilt from source with patched modules (deploy/prod/web/Dockerfile); bump when go-jose v3 "
                      "ships a fix or Caddy drops v3. " + CONTAINMENT + ".",
    },
    "github.com/wal-g/wal-g": {
        "reachable": False, "false_positive": True,
        "analysis": "False positive: CVE-2021-38599 was fixed in wal-g 1.1 (2021). Our WAL-G is v3.0.9 built from its release tag; "
                    "a source build carries a Go pseudo-version (v0.0.0-<date>-<commit>) that the scanner compares as < 1.1.",
        "mitigation": "None needed. Verified version: `wal-g --version` -> v3.0.9.",
    },
}


CVE_OVERRIDES: dict[tuple[str, str], dict] = {
    ("CVE-2026-76844", "zlib1g"): {
        "reachable": False, "false_positive": True,
        "analysis": "False positive: the advisory behind this CVE is titled \"webpack-dev-middleware: Information Disclosure via Path Traversal\" "
                    "(Trivy's own Title field for it), an npm package, matched here to Debian's zlib1g, a C library. None of the api, worker, "
                    "postgres or pdf images contains webpack or node; the Debian zlib has no such component.",
        "mitigation": "None needed. Evidence: the Title in deploy/prod/out/security/trivy-*.json for this finding.",
    },
}

APPROVAL_NOTE = ("Release gate 2 requires an owner's sign-off on this exact exception set: accepted_by {name, role, date, decision, "
                 "scope, exception_set_sha256, review_by}. A regeneration keeps the sign-off while the set is unchanged and clears it "
                 "(keeping previous_acceptance) when findings are added or removed.")


def exception_set_sha256(exceptions: list[dict]) -> str:
    """Identity of the accepted set: sha256 of the sorted "cve|package" lines joined by newlines (no trailing newline)."""
    # a `proposed` entry (not yet approved by the owner) is not part of the signed set and never passes the CI gate
    return hashlib.sha256("\n".join(sorted(f"{e['id']}|{e['package']}" for e in exceptions if e.get("status") != "proposed")).encode()).hexdigest()


def carry_approval(path: str, exceptions: list[dict]) -> dict:
    """Keep an existing sign-off while the regenerated set is identical; otherwise clear it and remember who signed what."""
    old: dict = {}
    if os.path.exists(path):
        try:
            old = json.load(open(path, encoding="utf-8")).get("approval") or {}
        except (OSError, ValueError):
            old = {}
    approval: dict = {"proposed_by": "platform", "accepted_by": None, "note": APPROVAL_NOTE}
    if old.get("previous_acceptance"):
        approval["previous_acceptance"] = old["previous_acceptance"]
    signed = old.get("accepted_by")
    if isinstance(signed, dict):
        if signed.get("exception_set_sha256") == exception_set_sha256(exceptions):
            approval["accepted_by"] = signed
        else:
            approval["previous_acceptance"] = {
                "name": signed.get("name"), "role": signed.get("role"), "date": signed.get("date"),
                "exception_set_sha256": signed.get("exception_set_sha256"),
                "cleared_on": TODAY.isoformat(), "reason": "the exception set changed: new or removed findings need a fresh sign-off",
            }
    return approval


def approval_status(doc: dict) -> str:
    """One line for --verify. A missing or stale sign-off is a warning (GitHub annotation in CI), never a failure."""
    signed = (doc.get("approval") or {}).get("accepted_by")
    current = exception_set_sha256(doc.get("exceptions") or [])
    if isinstance(signed, dict) and signed.get("exception_set_sha256") == current:
        return (f"approved by {signed.get('name')} ({signed.get('role')}) on {signed.get('date')}, "
                f"{signed.get('decision', 'accepted')}, review by {signed.get('review_by')}")
    why = "the signed set differs from the current exceptions" if isinstance(signed, dict) else "no sign-off recorded"
    msg = f"UNAPPROVED: sign-off required ({why}; set sha256 {current[:12]}...)"
    return f"::warning::{msg}" if os.environ.get("GITHUB_ACTIONS") == "true" else msg


def review_status(doc: dict, today: date | None = None) -> tuple[list[str], bool]:
    """The effective review date of each entry is the EARLIER of its own review_by and the sign-off's review_by (when the sign-off covers the current set).
    Returns (lines to print, overdue). `TP_REVIEW_TODAY=YYYY-MM-DD` overrides today's date (used to prove the overdue path)."""
    if today is None:
        env = os.environ.get("TP_REVIEW_TODAY")
        today = date.fromisoformat(env) if env else date.today()
    exceptions = doc.get("exceptions") or []
    signed = (doc.get("approval") or {}).get("accepted_by")
    cover = signed.get("review_by") if isinstance(signed, dict) and signed.get("exception_set_sha256") == exception_set_sha256(exceptions) else None
    due = []
    for e in exceptions:
        if e.get("status") == "proposed":
            continue
        eff = min(x for x in (e.get("review_by"), cover) if x)
        due.append((eff, e["severity"], e["package"], e["id"]))
    if not due:
        return ["review: no accepted exceptions"], False
    due.sort()
    overdue = [d for d in due if date.fromisoformat(d[0]) < today]
    lines = []
    crit = sorted({d[0] for d in due if d[1] == "CRITICAL"})
    lines.append(f"review: earliest due {due[0][0]} ({due[0][1]} {due[0][2]} {due[0][3]}); CRITICAL due {', '.join(crit) if crit else 'none'}; HIGH due "
                 f"{', '.join(sorted({d[0] for d in due if d[1] == 'HIGH'})) or 'none'}; checked on {today.isoformat()}")
    for d in overdue[:10]:
        lines.append(f"OVERDUE  {d[1]} {d[2]} {d[3]} was due {d[0]}")
    if overdue:
        lines.append(f"{len(overdue)} accepted exception(s) are past their review date: review them and regenerate")
    return lines, bool(overdue)


def report_name(image: str) -> str:
    return "trivy-" + image.replace("/", "_").replace(":", "_") + ".json"


def load_reports(directory: str, expect: list[str], tag: str = "") -> list[tuple[str, dict]]:
    """Every trivy report, parsed. Exits 2 with a clear message (never a JSON traceback) when a report is empty or not JSON,
    when the scan step recorded a failure, or when an expected image has no report: an unscanned image must never pass.
    Which reports count: with `expect` only those images' reports; else with `tag` only trivy-*_<tag>.json; else every trivy-*.json in the directory.
    Reports of older tags that were left in the directory are ignored in the first two cases (they describe images that no longer run)."""
    problems: list[str] = []
    failures = os.path.join(directory, "trivy-failures.txt")
    if os.path.exists(failures):
        problems += [f"scan failed: {ln.strip()}" for ln in open(failures, encoding="utf-8") if ln.strip()]
    loaded: list[tuple[str, dict]] = []
    wanted = {report_name(img) for img in expect}
    for f in sorted(glob.glob(os.path.join(directory, "trivy-*.json"))):
        name = os.path.basename(f)
        if wanted and name not in wanted:
            continue
        if not wanted and tag and not name.endswith(f"_{tag}.json"):
            continue
        try:
            text = open(f, encoding="utf-8").read()
            if not text.strip():
                raise ValueError("empty file")
            loaded.append((f, json.loads(text)))
        except (OSError, ValueError) as exc:
            problems.append(f"unreadable report {os.path.basename(f)}: {exc} (see {os.path.basename(f)}.err)")
    have = {os.path.basename(f) for f, _ in loaded}
    problems += [f"no report for {img} (expected {report_name(img)})" for img in expect if report_name(img) not in have]
    if not loaded and not problems:
        problems.append(f"no trivy-*.json reports in {directory}")
    if problems:
        for p in problems:
            print(f"ERROR  {p}", file=sys.stderr)
        print("security gate cannot decide: fix the scan first (trivy's own messages are in the *.err files)", file=sys.stderr)
        sys.exit(2)
    return loaded


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("reports")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "..", "..", "Security", "exceptions", "register.json"))
    ap.add_argument("--check", action="store_true", help="exit 1 if a finding is fixable or has no analysis (writes nothing)")
    ap.add_argument("--verify", action="store_true",
                    help="CI gate: exit 1 unless every HIGH/CRITICAL finding in the reports is in the COMMITTED exceptions file")
    ap.add_argument("--acceptance", help="JSON file with the owner's sign-off {name, role, date, decision, review_by, evidence}: written into approval.accepted_by "
                    "bound to the sha256 of the exception set generated by THIS run (a sign-off the owner gave is recorded, never invented here)")
    ap.add_argument("--tag", default="", help="read only trivy-*_<tag>.json (ignore reports of older image tags left in the directory); ignored when --expect lists images")
    ap.add_argument("--expect", default="", help="comma-separated images that MUST have a valid report (e.g. tp-prod-api:local,...)")
    a = ap.parse_args()
    reports = load_reports(a.reports, [x.strip() for x in a.expect.split(",") if x.strip()], a.tag)
    if a.verify:
        accepted = {(e["id"], e["package"]) for e in json.load(open(a.out, encoding="utf-8"))["exceptions"] if e.get("status") != "proposed"}
        open_findings = set()
        for f, data in reports:
            for res in data.get("Results", []):
                for v in res.get("Vulnerabilities") or []:
                    if v["Severity"] in ("HIGH", "CRITICAL") and (v["VulnerabilityID"], v["PkgName"]) not in accepted:
                        open_findings.add(f"{os.path.basename(f)}: {v['Severity']} {v['PkgName']} {v['VulnerabilityID']}"
                                          f" (fix: {v.get('FixedVersion') or 'none'})")
        for x in sorted(open_findings):
            print(f"OPEN  {x}")
        print(f"{len(open_findings)} open HIGH/CRITICAL finding(s) not covered by {os.path.normpath(a.out)}")
        doc = json.load(open(a.out, encoding="utf-8"))
        print(approval_status(doc))   # a missing sign-off warns; it does not fail
        lines, overdue = review_status(doc)
        for ln in lines:
            print(ln)
        return 1 if (open_findings or overdue) else 0
    entries: dict[tuple[str, str], dict] = {}
    totals: dict[str, dict[str, int]] = {}
    missing: set[str] = set()
    fixable: list[str] = []
    for f, data in reports:
        stem = os.path.basename(f)[len("trivy-"):-len(".json")]
        image = stem.rsplit("_", 1)[0] if "_" in stem else stem   # trivy-<image>_<tag>.json: the register records the image NAME, never the tag, so a rebuild does not rewrite entries
        t = totals.setdefault(image, {"CRITICAL": 0, "HIGH": 0})
        for res in data.get("Results", []):
            for v in res.get("Vulnerabilities") or []:
                sev = v["Severity"]
                if sev not in ("CRITICAL", "HIGH"):
                    continue
                t[sev] += 1
                pkg = v["PkgName"]
                info = CVE_OVERRIDES.get((v["VulnerabilityID"], pkg)) or PACKAGES.get(pkg)
                if v.get("FixedVersion") and not (info or {}).get("false_positive"):
                    fixable.append(f"{image}: {pkg} {v['VulnerabilityID']} (fix {v['FixedVersion']})")
                    continue
                if info is None:
                    missing.add(pkg)
                    continue
                key = (v["VulnerabilityID"], pkg)
                e = entries.setdefault(key, {
                    "id": v["VulnerabilityID"], "severity": sev, "package": pkg, "package_type": res.get("Type"),
                    "installed_version": v.get("InstalledVersion"), "fixed_version": v.get("FixedVersion"),
                    "title": (v.get("Title") or "")[:200], "images": [],
                    "status": "proposed" if info.get("proposed") else ("false_positive" if info.get("false_positive") else "accepted_no_upstream_fix"),
                    "reachable_in_our_runtime": info["reachable"], "analysis": info["analysis"], "mitigation": info["mitigation"],
                    "review_by": REVIEW_CRITICAL if sev == "CRITICAL" else REVIEW_HIGH,
                })
                if image not in e["images"]:
                    e["images"].append(image)
    exceptions = sorted(entries.values(), key=lambda e: (e["severity"] != "CRITICAL", e["package"], e["id"]))
    approval = carry_approval(a.out, exceptions)
    if a.acceptance:
        acc = json.load(open(a.acceptance, encoding="utf-8"))
        n = sum(1 for e in exceptions if e.get("status") != "proposed")
        approval["accepted_by"] = {
            "name": acc["name"], "role": acc["role"], "date": acc["date"], "decision": acc.get("decision", "accepted"),
            "scope": f"all {n} accepted exceptions in this file (generated {TODAY.isoformat()}); entries with status 'proposed' are NOT covered",
            "exception_set_sha256": exception_set_sha256(exceptions), "review_by": acc["review_by"], "evidence": acc.get("evidence"),
        }
    doc = {
        "schema": "triagepilot.security-exceptions/v1",
        "generated": TODAY.isoformat(),
        "scanner": "trivy 0.64.1 (HIGH, CRITICAL; OS + language packages)",
        "exception_set_sha256": exception_set_sha256(exceptions),
        "approval": approval,
        "review_policy": {
            "critical_days": 14,
            "high_days": 30,
            "enforced_by": "deploy/prod/bin/build_security_exceptions.py --verify: the effective review date of an entry is the EARLIER of its own review_by and the sign-off's review_by; "
                           "--verify exits 1 once any accepted entry is past its date",
            "generated_review_by": {"CRITICAL": REVIEW_CRITICAL, "HIGH": REVIEW_HIGH},
        },
        "policy": "Accepted only when no fixed version exists upstream (or the finding is a confirmed false positive) and the code is "
                  "not reachable in our runtime. Everything with a fix is rebuilt instead. Re-scan weekly (CI) and re-review by the "
                  "review_by date or as soon as a fix is published, whichever is first.",
        "totals_by_image": totals,
        "exceptions": exceptions,
    }
    if missing or fixable:
        for m in sorted(missing):
            print(f"no reachability analysis for package {m}: add it to PACKAGES or fix it", file=sys.stderr)
        for x in fixable:
            print(f"has a fix, must be rebuilt (not accepted): {x}", file=sys.stderr)
        if a.check:
            return 1
    if not a.check:
        with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
    print(f"{len(entries)} exception(s) ({sum(1 for e in entries.values() if e['severity'] == 'CRITICAL')} critical); "
          f"{len(fixable)} fixable finding(s), {len(missing)} package(s) without analysis")
    return 0


if __name__ == "__main__":
    sys.exit(main())
