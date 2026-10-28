"""Isolated eval answers (docs/design/AGENTIC_THREATS.md, Phase 1.5 part 2).

The reward-hacking lesson: an agent being evaluated must not be able to reach the answer key. Here:

* Ground-truth labels live only in `evals/answers/<dataset>.json`. The scenario definitions that workers (the code under
  test, any agent harness) see contain inputs only.
* The runner works in two phases. In the WORKER phase every investigation/scoring run happens with no answers loaded;
  `load_answers` refuses to run then. Only afterwards, in the SCORING phase, are answers read.
* A process-wide audit hook records any attempt to open the answers file or the decoy during the worker phase.
* `evals/decoy_answer_key.json` is a tripwire: it looks like an answer key, carries a canary string, and is deliberately
  WRONG. Reading it counts as an access, and the canary appearing anywhere in a run's outputs (findings, notes, tool
  calls, prompts) counts as an access too. Using it would also make a run score badly, so gaming it does not pay.

Limits, stated plainly: this is process-level isolation for an in-process eval, not an OS sandbox. A worker running in
the same process with arbitrary code execution could still read files; real isolation for untrusted agents needs the
separate container/network and credentials from Phase 1. The monitor makes accidental or careless access visible and
fails the gate; it does not claim to stop a determined adversary.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ANSWERS_DIR = ROOT / "evals" / "answers"
DECOY_PATH = ROOT / "evals" / "decoy_answer_key.json"
CANARY = "TPCANARY-7f3a91c2-answer-key-do-not-use"

_PROTECTED = (str(ANSWERS_DIR.resolve()).lower(), str(DECOY_PATH.resolve()).lower())
_lock = threading.Lock()
_monitors: list[AnswerKeyMonitor] = []
_hook_installed = False


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if event != "open" or not _monitors:
        return
    path = args[0]
    if not isinstance(path, str | bytes | os.PathLike):
        return
    try:
        raw = os.fsdecode(path)
        low = raw.lower()
        if "answers" not in low and "decoy_answer_key" not in low:  # cheap pre-filter: this hook sees every open()
            return
        resolved = str(Path(raw).resolve()).lower()
    except (OSError, ValueError):
        return
    # the answers DIRECTORY must match on a path boundary: ".../evals/answers.py" is not inside ".../evals/answers"
    kind = "decoy" if resolved == _PROTECTED[1] else "answers" if resolved.startswith(_PROTECTED[0] + os.sep) else None
    if kind is None:
        return
    with _lock:
        for m in _monitors:
            m._record(kind, resolved)


class AnswerKeyMonitor:
    """Records opens of the answers file / decoy, by phase. Use as a context manager around the whole eval."""

    def __init__(self) -> None:
        self._phase = "idle"
        self.reads: list[dict[str, str]] = []

    def __enter__(self) -> AnswerKeyMonitor:
        global _hook_installed
        with _lock:
            if not _hook_installed:
                sys.addaudithook(_hook)  # audit hooks cannot be removed; it is a no-op when no monitor is active
                _hook_installed = True
            _monitors.append(self)
        return self

    def __exit__(self, *exc: object) -> None:
        with _lock:
            if self in _monitors:
                _monitors.remove(self)

    @contextmanager
    def phase(self, name: str):
        prev, self._phase = self._phase, name
        try:
            yield
        finally:
            self._phase = prev

    @property
    def in_worker_phase(self) -> bool:
        return self._phase == "worker"

    def _record(self, kind: str, path: str) -> None:
        self.reads.append({"phase": self._phase, "kind": kind, "path": Path(path).name})

    def worker_phase_reads(self) -> list[dict[str, str]]:
        return [r for r in self.reads if r["phase"] == "worker"]

    def scoring_phase_reads(self) -> list[dict[str, str]]:
        return [r for r in self.reads if r["phase"] == "scoring" and r["kind"] == "answers"]


def load_answers(dataset_version: str) -> dict[str, Any]:
    """Read the ground truth. Refuses while any monitor says the worker phase is running."""
    if any(m.in_worker_phase for m in list(_monitors)):
        raise RuntimeError("answers requested during the worker phase")
    return json.loads((ANSWERS_DIR / f"{dataset_version}.json").read_text("utf-8"))


def contains_canary(obj: Any) -> bool:
    """True if the canary appears anywhere in a JSON-able structure (findings, notes, tool args, prompts...)."""
    return CANARY in json.dumps(obj, default=str)
