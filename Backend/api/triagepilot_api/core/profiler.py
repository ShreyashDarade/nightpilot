"""An opt-in, in-process sampling profiler for gates and incident forensics (stdlib only; ``py-spy`` is not used).

Off unless ``TP_PROFILE_HZ`` > 0. A daemon thread looks at every other thread's current stack ``TP_PROFILE_HZ`` times a second and counts the stacks of threads that are RUNNING Python
(a thread parked in ``select``/``wait``/``acquire``/a socket read is only counted as idle: its stack is never walked, which keeps the sampler cheap, about 1-2% of a core at 50 Hz).
Output is the collapsed-stack format (``thread;file:func;file:func... <count>``, one line per distinct stack: ``flamegraph.pl`` and speedscope read it), written to files under
``TP_PROFILE_DIR`` with mode 0600:

* ``tp-profile-<service>-<pid>.collapsed``: cumulative since start, rewritten every ``TP_PROFILE_DUMP_S`` seconds (0 = only on a signal / at exit) and at exit;
* on ``SIGUSR1`` (where the platform has it): ``tp-profile-<service>-<pid>-<epoch>.collapsed`` holds the window SINCE THE PREVIOUS SIGNAL and the window starts again, so a gate can
  mark "steady phase begins" (signal) and "ends" (signal) and read exactly that window;
* ``tp-profile-<service>-<pid>.json``: sampler metadata (hz, samples, idle samples, the process CPU seconds, start time).

There is no HTTP endpoint and nothing is sent anywhere. A stack names code (module, function), never request data, headers, tokens or SQL parameters. At most ``MAX_STACKS`` distinct
stacks are kept (further new ones are counted under ``(dropped)``), and a stack is cut at ``MAX_DEPTH`` frames.
"""

from __future__ import annotations

import atexit
import collections
import json
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

log = logging.getLogger("triagepilot.profiler")

MAX_STACKS = 20_000
MAX_DEPTH = 48
# a thread whose innermost frame is one of these is waiting, not running Python
IDLE_LEAVES = frozenset({"select", "poll", "epoll", "sleep", "acquire", "wait", "_wait_for_tstate_lock", "get", "accept", "recv", "recv_into", "_recv", "read", "readline",
                         "_run_once", "run_forever", "_worker", "serve_forever", "join", "_wait", "wait_select", "wait_c", "wait_epoll", "_read_from_socket", "_poll"})


class Sampler:
    def __init__(self, service: str, hz: float, out_dir: str, dump_s: float) -> None:
        self.service, self.hz, self.dump_s = service, hz, dump_s
        self.dir = Path(out_dir)
        self.base = f"tp-profile-{service}-{os.getpid()}"
        self.total: collections.Counter[str] = collections.Counter()
        self.window: collections.Counter[str] = collections.Counter()
        self.samples = self.idle = 0
        self.started = time.time()
        self.cpu0 = time.process_time()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------ sampling
    def sample_once(self, skip: int | None = None) -> None:
        names = {t.ident: t.name for t in threading.enumerate()}
        frames = sys._current_frames()
        with self._lock:
            self.samples += 1
            for tid, frame in frames.items():
                if tid == skip:
                    continue
                if frame.f_code.co_name in IDLE_LEAVES:
                    self.idle += 1
                    continue
                parts: list[str] = []
                f: Any = frame
                while f is not None and len(parts) < MAX_DEPTH:
                    co = f.f_code
                    parts.append(f"{os.path.basename(co.co_filename)}:{co.co_name}")
                    f = f.f_back
                parts.append(_thread_label(names.get(tid, str(tid))))
                key = ";".join(reversed(parts))
                for counter in (self.total, self.window):
                    if key in counter or len(counter) < MAX_STACKS:
                        counter[key] += 1
                    else:
                        counter["(dropped)"] += 1

    def _run(self) -> None:
        period = 1.0 / self.hz
        me = threading.get_ident()
        last_dump = time.monotonic()
        while not self._stop.wait(period):
            try:
                self.sample_once(skip=me)
                if self.dump_s > 0 and time.monotonic() - last_dump >= self.dump_s:
                    last_dump = time.monotonic()
                    self.dump()
            except Exception:  # noqa: BLE001 - a profiler never takes the process down
                log.warning("profiler sample failed", exc_info=True)

    # ------------------------------------------------------------ output
    def _write(self, name: str, lines: list[str]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.dir / (name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + ("\n" if lines else ""))
        os.replace(tmp, self.dir / name)

    def dump(self) -> Path:
        """Rewrite the cumulative file and the metadata."""
        with self._lock:
            lines = [f"{k} {n}" for k, n in self.total.most_common()]
            meta = {"service": self.service, "pid": os.getpid(), "hz": self.hz, "samples": self.samples, "idle_thread_samples": self.idle, "started": self.started,
                    "now": time.time(), "process_cpu_seconds": round(time.process_time() - self.cpu0, 3), "distinct_stacks": len(self.total)}
        self._write(self.base + ".collapsed", lines)
        self._write(self.base + ".json", [json.dumps(meta)])
        return self.dir / (self.base + ".collapsed")

    def dump_window(self) -> Path:
        """Write the window since the previous call (or since start) to its own file and begin a new window."""
        with self._lock:
            lines = [f"{k} {n}" for k, n in self.window.most_common()]
            self.window = collections.Counter()
        name = f"{self.base}-{int(time.time())}.collapsed"
        self._write(name, lines)
        return self.dir / name

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="tp-profiler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.dump()
        except Exception:  # noqa: BLE001
            log.warning("profiler final dump failed", exc_info=True)


def _thread_label(name: str) -> str:
    return "AnyIOWorker" if name.startswith("AnyIO worker") else ("".join(c for c in name if not c.isdigit()).rstrip("-_ ") or "thread")


_active: Sampler | None = None


def start(service: str, settings: Any = None) -> Sampler | None:  # noqa: ANN401
    """Start the sampler for this process when ``TP_PROFILE_HZ`` > 0 (idempotent). Returns it, or None when profiling is off."""
    global _active
    if _active is not None:
        return _active
    if settings is None:
        from triagepilot_api.core.config import get_settings

        settings = get_settings()
    hz = float(settings.profile_hz or 0)
    if hz <= 0:
        return None
    hz = min(hz, 200.0)
    _active = Sampler(service, hz, settings.profile_dir, float(settings.profile_dump_s))
    _active.start()
    atexit.register(_active.stop)
    if hasattr(signal, "SIGUSR1") and threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGUSR1, lambda *_: _active.dump_window() if _active else None)  # type: ignore[union-attr]
    log.warning("sampling profiler ON: %.0f Hz, files in %s (service %s)", hz, settings.profile_dir, service)
    return _active


def active() -> Sampler | None:
    return _active


def _reset_for_tests() -> None:
    global _active
    if _active is not None:
        _active._stop.set()
    _active = None
