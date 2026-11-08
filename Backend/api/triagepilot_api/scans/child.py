"""The scan's child process: ``python -I -m triagepilot_api.scans.child <archive> <memory MiB>`` reads one archive with lane DATA's scanner and prints ONE JSON document on stdout.

It exists so that nothing a hostile repository does to the scanner can reach the API: the parent (``scans.isolated``) kills it on a wall-clock limit, and on Linux it is started with an address-space
limit (RLIMIT_AS) of its own. A regular expression that runs away holds the interpreter's global lock, so in-process it would freeze every request of the API; here it freezes only this process.

The report is CAPPED before it is printed (``cap_report``): the highest severities first, then a single "N more" entry, so one archive can never hand the API (or the database) a 50 MB report.
It has no database, no secrets and no network access of its own: the parent gives it a minimal environment.
"""

from __future__ import annotations

import json
import sys
from typing import Any

FINDINGS_CAP = 500  # findings kept in a stored report (the scanner sorts the most severe first)
SKIPPED_CAP = 200  # skipped-file entries kept
EXIT_MEMORY = 3
EXIT_REFUSED = 4  # the archive cannot be opened as a repository (the message is safe to show)


def cap_report(doc: dict[str, Any], *, max_findings: int = FINDINGS_CAP, max_skipped: int = SKIPPED_CAP) -> dict[str, Any]:
    """The report with its lists bounded. ``summary`` and the totals describe the FULL report; the lists say how much was left out."""
    findings = list(doc.get("findings") or [])
    skipped = list(doc.get("files_skipped") or [])
    out = dict(doc)
    out["findings_total"], out["files_skipped_total"] = len(findings), len(skipped)
    if len(findings) > max_findings:
        out["findings"] = findings[:max_findings] + [{"rule_id": "SC-REPO-100", "kind": "repository", "severity": "info", "file": "", "line": 0, "snippet": "",
                                                      "explanation": f"{len(findings) - max_findings} more findings are not stored: a report keeps its {max_findings} most severe."}]
    if len(skipped) > max_skipped:
        out["files_skipped"] = skipped[:max_skipped]
    return out


def main(argv: list[str]) -> int:
    archive, memory_mb = argv[1], int(argv[2]) if len(argv) > 2 else 0
    if memory_mb > 0:
        try:
            import resource  # Linux / macOS only: the dev host on Windows has no per-process limit

            limit = memory_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        except (ImportError, ValueError, OSError):
            pass
    try:
        from triagepilot.detectors.supply_chain.repo_scanner import Limits, RepositoryError, scan_archive

        try:
            report = scan_archive(archive, limits=Limits())
        except RepositoryError as exc:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)[:300]}))
            return EXIT_REFUSED
        sys.stdout.write(json.dumps({"ok": True, "doc": cap_report(report.as_dict())}, separators=(",", ":")))
        return 0
    except MemoryError:
        return EXIT_MEMORY


if __name__ == "__main__":
    sys.exit(main(sys.argv))
