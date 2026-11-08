"""The shapes every repository-scanner module returns: findings per file, and the dependencies read from manifests."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
# the API's finding kinds: malicious_package (a dependency the OpenSSF database lists), install_hook (npm lifecycle scripts, setup.py), build_hook (MSBuild Exec targets, Makefile, git hooks),
# auto_run_task (.vscode/tasks.json runOn folderOpen), obfuscation (decoded-string execution, blobs, curl|sh); manifest (risky dependency specs) and repository (files the scanner could not read) are informational
CATEGORIES = ("malicious_package", "install_hook", "build_hook", "auto_run_task", "obfuscation", "manifest", "repository")
SNIPPET_MAX = 200


def severity_rank(s: str) -> int:
    return SEVERITIES.index(s)


@dataclass(frozen=True)
class ScanFinding:
    """One thing a rule found in one file. `line` is 1-based (0 when the finding is about the whole file); `snippet` is the offending text, clipped to SNIPPET_MAX characters;
    `explanation` says in plain language why it matters (what the code could do, never a verdict that the repository is malicious); `extra` carries rule-specific facts
    (package name/version, advisory ids, entropy, decoded length ...)."""

    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    snippet: str
    explanation: str
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category {self.category!r}")

    def as_dict(self) -> dict[str, Any]:
        pkg = self.extra.get("package")
        return {"rule_id": self.rule_id, "kind": self.category, "severity": self.severity, "file": self.file, "line": self.line, "snippet": self.snippet[:SNIPPET_MAX],
                "explanation": self.explanation, "package": pkg if isinstance(pkg, dict) else None, "extra": {k: v for k, v in self.extra.items() if k != "package"}}


def clip(text: str, n: int = SNIPPET_MAX) -> str:
    """A single-line snippet: whitespace collapsed, clipped with an ellipsis."""
    one = " ".join(text.split())
    return one if len(one) <= n else one[: n - 1] + "…"


@dataclass(frozen=True)
class Dependency:
    """A package a manifest names. `ecosystem` uses the OSV names: npm, PyPI, Go, crates.io, NuGet. `version` is the exact version when the file pins one (lock files), else None;
    `spec` is the raw requirement text; `kind` is direct | locked | dev; `line` is 1-based (0 when unknown)."""

    ecosystem: str
    name: str
    version: str | None
    spec: str
    file: str
    line: int
    kind: str = "direct"
