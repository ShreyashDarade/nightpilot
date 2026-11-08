"""Run the repository scanner in a child process that the API can kill.

``run_isolated(path, timeout_s=..., memory_mb=...)`` starts ``python -I -m triagepilot_api.scans.child`` (a fresh interpreter: "spawn" semantics on every platform, nothing inherited but a minimal
environment), waits at most ``timeout_s`` and returns the capped report document. On the time limit the child is killed (the whole API stays responsive, which an in-process scan cannot promise: a
runaway regular expression holds the interpreter lock). On Linux the child also carries an address-space limit, and a child that runs out of memory fails the scan with that reason.
Failures are :class:`ScanFailed` with a short, safe message; the child's stderr is discarded (it could echo repository content).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

MAX_OUTPUT_BYTES = 16 * 1024 * 1024  # a capped report is well under this; anything larger is not a report
_PASS_ENV = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "LANG", "LC_ALL", "HOME", "TP_DATASETS_DIR", "TP_OSSF_INDEX")  # no TP_* secret, no database or provider setting


class ScanFailed(Exception):
    """The scan did not produce a report. ``message`` is safe to show; ``reason`` is machine readable: time_limit | memory | refused | crashed | bad_output."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason, self.message = reason, message


def run_isolated(path: Path, *, timeout_s: float, memory_mb: int = 0) -> dict[str, Any]:
    env = {k: os.environ[k] for k in _PASS_ENV if k in os.environ}
    cmd = [sys.executable, "-I", "-m", "triagepilot_api.scans.child", str(path), str(max(memory_mb, 0))]
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0  # type: ignore[attr-defined]
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, creationflags=flags)  # noqa: S603 - fixed argv, our own module
    try:
        out, _ = proc.communicate(timeout=max(timeout_s, 1.0))
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise ScanFailed("time_limit", f"the scan hit the time limit ({int(timeout_s)} s) and was stopped") from None
    if len(out) > MAX_OUTPUT_BYTES:
        raise ScanFailed("bad_output", "the scanner returned more than a report can hold")
    try:
        doc = json.loads(out.decode("utf-8")) if out else None
    except ValueError:
        doc = None
    if proc.returncode == 0 and isinstance(doc, dict) and doc.get("ok") and isinstance(doc.get("doc"), dict):
        return doc["doc"]
    if isinstance(doc, dict) and doc.get("ok") is False:
        raise ScanFailed("refused", str(doc.get("error") or "the archive cannot be opened as a repository")[:300])
    if proc.returncode == 3:
        raise ScanFailed("memory", f"the scan used more memory than its limit ({memory_mb} MiB) and was stopped")
    raise ScanFailed("crashed", f"the scanner stopped unexpectedly (exit status {proc.returncode})")
