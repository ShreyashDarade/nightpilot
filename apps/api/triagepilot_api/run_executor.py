"""Bounded executor for investigation runs.

The request path only *enqueues*. A fixed number of worker threads (``TP_MAX_CONCURRENT_RUNS``) pull jobs and call the
dispatcher; everything beyond capacity simply waits, and the run row stays ``queued`` until a slot picks it up (the dispatcher
flips it to ``running`` in one guarded write). Properties:

* bounded concurrency: hosted runs take 35-85 s, so an unbounded thread per run (or the request pool) would starve the API;
* per-tenant round-robin: one tenant's burst cannot starve the others;
* cancel / kill switch while queued need no special handling here: the dispatcher refuses any run that is no longer ``queued``;
* clean shutdown: stop accepting, let running jobs finish for up to ``drain_s``; jobs still queued stay ``queued`` in the database and
  are re-enqueued by :func:`recover` on the next start;
* ``TP_RUN_EXECUTOR=sync`` runs the dispatcher inline (tests only: the TestClient then sees finished runs after the request).
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from collections.abc import Callable

log = logging.getLogger("triagepilot.run_executor")

Runner = Callable[[str, str], None]  # (run_id, tenant_id)


class RunExecutor:
    def __init__(self, runner: Runner, max_concurrency: int = 8, name: str = "run-worker"):
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be >= 1")
        self._runner = runner
        self.capacity = max_concurrency
        self._cond = threading.Condition()
        self._queues: dict[str, deque[str]] = {}
        self._rr: deque[str] = deque()  # tenants with waiting jobs, in round-robin order
        self._running = 0
        self._closed = False
        self._threads = [threading.Thread(target=self._loop, name=f"{name}-{i}", daemon=True) for i in range(max_concurrency)]
        for t in self._threads:
            t.start()

    # ------------------------------------------------------------------ public

    def submit(self, tenant_id: str, run_id: str) -> bool:
        """Enqueue and return immediately. False once shutdown has begun (the run stays queued in the DB for recovery)."""
        with self._cond:
            if self._closed:
                return False
            q = self._queues.setdefault(tenant_id, deque())
            if not q:
                self._rr.append(tenant_id)
            q.append(run_id)
            self._cond.notify()
            return True

    def stats(self) -> dict[str, int]:
        with self._cond:
            return {"running": self._running, "queued": sum(len(q) for q in self._queues.values()), "capacity": self.capacity}

    def shutdown(self, drain_s: float = 20.0) -> dict[str, int]:
        """Stop accepting work and wait up to ``drain_s`` for running jobs. Returns what was left (queued ones stay queued in the DB)."""
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        deadline = time.monotonic() + drain_s
        for t in self._threads:
            t.join(max(0.0, deadline - time.monotonic()))
        return self.stats()

    # ------------------------------------------------------------------ internals

    def _next(self) -> tuple[str, str] | None:
        """Round-robin across tenants. Caller holds the lock."""
        while self._rr:
            tenant = self._rr.popleft()
            q = self._queues.get(tenant)
            if not q:
                self._queues.pop(tenant, None)
                continue
            run_id = q.popleft()
            if q:
                self._rr.append(tenant)  # still has work: goes to the back of the line
            else:
                self._queues.pop(tenant, None)
            return tenant, run_id
        return None

    def _loop(self) -> None:
        while True:
            with self._cond:
                while True:
                    if self._closed:  # shutdown: finish what is running, do not START queued jobs (they stay queued in the DB)
                        return
                    job = self._next()
                    if job is not None:
                        break
                    self._cond.wait()
                self._running += 1
            tenant, run_id = job
            try:
                self._runner(run_id, tenant)
            except Exception:  # noqa: BLE001 - the dispatcher records its own failures; never kill a worker thread
                log.error("run worker crashed run=%s", run_id, exc_info=True)
            finally:
                with self._cond:
                    self._running -= 1
                    self._cond.notify_all()
