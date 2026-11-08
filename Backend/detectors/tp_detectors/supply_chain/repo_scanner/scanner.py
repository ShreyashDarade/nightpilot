"""The repository scanner's entry points: read a checkout directory or an archive, run every static rule, return one report.

    scan_directory(path, *, index=None, limits=None) -> ScanReport
    scan_archive(path_or_bytes, *, index=None, limits=None) -> ScanReport

Static only: files are READ (never executed, imported or extracted to disk), no network, no subprocess. Every file the scan could not read (a link, a path that tried to leave the repository, a
file over the size cap, a zip bomb ratio) is reported as a `repository` finding, so a repository is never "clean" merely because part of it was skipped.
"""

from __future__ import annotations

import io
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .findings import SEVERITIES, Dependency, ScanFinding, clip, severity_rank
from .install_hooks import scan_install_hooks
from .malicious_packages import MaliciousIndex, findings_for, load_malicious_index
from .manifests import parse_dependencies
from .repository import INCOMPLETE_REASONS, Limits, Repository, RepositoryError, open_bytes, open_repository

try:  # the obfuscation rules are a separate module: when it is not installed the report SAYS so (SC-REPO-004) instead of looking clean
    from .obfuscation import scan_obfuscation
except ModuleNotFoundError as _exc:
    if _exc.name != f"{__package__}.obfuscation":
        raise  # a missing dependency of the module is a real defect
    scan_obfuscation = None

SCANNER_VERSION = "repo-scanner-1.0.0"

_SKIP_TEXT = {
    "link": "a symbolic or hard link: never followed (it could point outside the repository)",
    "special": "not a regular file (device, pipe or socket)",
    "unsafe_path": "its path tries to leave the repository (absolute, `..`, drive letter or NUL): refused",
    "too_many_files": "the repository holds more files than the scan limit: this one was not read",
    "total_size": "the archive's total size is over the limit: this file was not read",
    "ratio": "its compression ratio is far above normal (zip bomb guard): not read",
    "not_read_budget": "the in-memory read budget for archives was used up: not read",
    "link_inside": "a symbolic or hard link whose target stays inside the repository: the link is not followed, its target is scanned as the file it is",
    "unreadable": "the file could not be read",
    "excluded_dir": "a vendored / build-output / VCS directory that is not scanned as a whole (only `.git/hooks`, `.git/config` and `node_modules/*/package.json` install scripts are read)",
}
MAX_FINDINGS = 5_000  # findings listed in one report; the rest are counted by severity in `suppressed_by_severity` and summarised by one SC-REPO-006 finding


@dataclass
class ScanReport:
    source: str
    source_kind: str
    files_scanned: int
    bytes_scanned: int
    files_skipped: list[dict[str, str]]
    dependencies_found: int
    malicious_packages_db_version: str | None
    findings: list[ScanFinding]
    scanner_version: str = SCANNER_VERSION
    dependencies: list[Dependency] = field(default_factory=list, repr=False)
    suppressed_by_severity: dict[str, int] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        by_sev = Counter(f.severity for f in self.findings)
        by_sev.update(self.suppressed_by_severity)
        by_kind = Counter(f.category for f in self.findings)
        top = max((f.severity for f in self.findings), key=severity_rank, default=None)
        return {"by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES}, "by_kind": dict(sorted(by_kind.items())),
                "files_with_findings": len({f.file for f in self.findings}), "highest_severity": top}

    def as_dict(self) -> dict[str, Any]:
        return {"scanner_version": self.scanner_version, "source": self.source, "source_kind": self.source_kind, "files_scanned": self.files_scanned, "bytes_scanned": self.bytes_scanned,
                "files_skipped": self.files_skipped, "dependencies_found": self.dependencies_found, "malicious_packages_db_version": self.malicious_packages_db_version,
                "findings": [f.as_dict() for f in self.findings], "findings_suppressed": sum(self.suppressed_by_severity.values()), "summary": self.summary()}


def _scan(repo: Repository, index: MaliciousIndex | None) -> ScanReport:
    findings: list[ScanFinding] = []
    deps, manifest_findings = parse_dependencies(repo)
    findings += manifest_findings
    findings += scan_install_hooks(repo)
    if scan_obfuscation is not None:
        findings += scan_obfuscation(repo)
    else:
        findings.append(ScanFinding("SC-REPO-004", "medium", "repository", "", 0, "", "The obfuscation rules (decoded-string execution, encoded blobs, curl-pipe-shell) are NOT installed in this scanner: "
                                    "this scan did not look for them. Manifests, install hooks and malicious-package checks ran."))
    if index is None:
        index = load_malicious_index()
    if index is not None:
        findings += findings_for(deps, index)
    else:
        findings.append(ScanFinding("SC-REPO-001", "info", "repository", "", 0, "", "No malicious-package database is installed on this scanner, so dependencies were NOT checked "
                                    "against the OpenSSF malicious-packages list. Install it (see the datasets lock) to enable that check."))
    for s in repo.skipped:
        sev = "info" if s.reason == "excluded_dir" else "low" if s.reason in ("unsafe_path", "ratio") else "info"
        findings.append(ScanFinding("SC-REPO-002", sev, "repository", s.path, 0, clip(s.path), f"Not scanned: {_SKIP_TEXT.get(s.reason, s.reason)}.", {"reason": s.reason}))
    for reason, n in sorted(repo.skipped_more.items()):
        findings.append(ScanFinding("SC-REPO-002", "info", "repository", "", 0, f"{n} more", f"{n} more entries were not scanned for this reason and are not listed one by one: {_SKIP_TEXT.get(reason, reason)}.", {"reason": reason, "count": n}))
    gaps: dict[str, int] = {}
    for s in repo.skipped:
        if s.reason in INCOMPLETE_REASONS:
            gaps[s.reason] = gaps.get(s.reason, 0) + 1
    for reason, n in repo.skipped_more.items():
        if reason in INCOMPLETE_REASONS:
            gaps[reason] = gaps.get(reason, 0) + n
    if gaps or not repo.files:
        parts = ", ".join(f"{n} {r}" for r, n in sorted(gaps.items()))
        findings.append(ScanFinding("SC-REPO-005", "medium", "repository", "", 0, "incomplete scan" if gaps else "no files scanned",
                                    ("This scan is INCOMPLETE: " + parts + " entries could not be read, so a clean result does not cover them." if gaps else "No file was scanned: the repository is empty or every entry was refused, so there is nothing a clean result could mean."),
                                    {"skipped": gaps, "files_scanned": len(repo.files)}))
    for f in repo.files:
        if f.truncated:
            findings.append(ScanFinding("SC-REPO-003", "info", "repository", f.path, 0, "", f"Only the first {repo.limits.max_file_bytes} bytes of this {f.size}-byte file were scanned.",
                                        {"size": f.size, "scanned": repo.limits.max_file_bytes}))
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.file, f.line, f.rule_id))
    suppressed: dict[str, int] = {}
    if len(findings) > MAX_FINDINGS:
        for f in findings[MAX_FINDINGS:]:
            suppressed[f.severity] = suppressed.get(f.severity, 0) + 1
        findings = findings[:MAX_FINDINGS]
        findings.append(ScanFinding("SC-REPO-006", "info", "repository", "", 0, f"{sum(suppressed.values())} more", f"{sum(suppressed.values())} further findings are not listed (the report keeps the {MAX_FINDINGS} most severe); "
                                    "their counts by severity are in the summary.", {"suppressed": dict(suppressed)}))
    return ScanReport(source=repo.source, source_kind=repo.kind, files_scanned=len(repo.files), bytes_scanned=sum(min(f.size, repo.limits.max_file_bytes) for f in repo.files),
                      files_skipped=[{"path": s.path, "reason": s.reason} for s in repo.skipped], dependencies_found=len(deps), dependencies=deps,
                      malicious_packages_db_version=index.version if index is not None else None, findings=findings, suppressed_by_severity=suppressed)


def scan_directory(path: str | Path, *, index: MaliciousIndex | None = None, limits: Limits | None = None) -> ScanReport:
    """Scan a checkout. Symbolic links are never followed (and are reported as skipped). Raises RepositoryError when `path` is not a directory."""
    p = Path(path)
    if not p.is_dir():
        raise RepositoryError("not a directory")
    return _scan(open_repository(p, limits), index)


def scan_archive(path: str | Path | bytes, *, index: MaliciousIndex | None = None, limits: Limits | None = None) -> ScanReport:
    """Scan a .zip / .tar / .tar.gz given as a path, or a .zip given as bytes. The archive is read in memory, member by member: nothing is extracted. Raises RepositoryError for anything else."""
    if isinstance(path, (bytes, bytearray)):
        return _scan(open_bytes(bytes(path), limits=limits), index)
    p = Path(path)
    if p.is_dir():
        raise RepositoryError("a directory: use scan_directory")
    return _scan(open_repository(p, limits), index)


__all__ = ["SCANNER_VERSION", "Limits", "MaliciousIndex", "RepositoryError", "ScanReport", "io", "load_malicious_index", "scan_archive", "scan_directory"]
