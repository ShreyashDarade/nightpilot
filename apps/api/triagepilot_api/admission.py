"""Admission control: how many requests a process serves at once, and which ones are refused first when it cannot keep up (gate r10: overload that does not recover).

Why the old fixed budget failed. One API process runs about one core of Python, so 14 requests served at once do not finish sooner than 4 would: they share the same CPU and the same
GIL 14 ways, each lives 14x longer, each holds a database connection and an open transaction, and the ones that queued up to 5 s for a slot are then served late. A host that is already
saturated makes every process cost ~2.4x the CPU, so nominal load again needs more than the host has, and nothing in the system sheds: a metastable overload. A request refused with a
503 costs ~1 ms of CPU against ~25 ms for a read, so refusing work is what lets the host fall back below the knee.

What this module does, per pool (``console``, ``ingest``, ``internal``):

* ``AdaptiveLimit``: an AIMD limit on concurrent requests, driven by how long requests HOLD a slot (not by CPU, which a gate cannot see per request). Once a second it compares the
  window's median hold time with a low-load baseline (the lowest window median of the last minute). Queueing plus a median above 2x the baseline, or a long queue wait, cuts the limit by
  20% (at most once per 2 windows); queueing with a healthy median adds 1; an idle window adds 1 back. Bounded by ``[min_limit, max_limit]``; it starts at the maximum.
* ``Gate``: the slots, a wait queue ordered by tier then arrival, a wait CAP (a request that cannot get a slot within it is refused at once, instead of being served late), and a
  ``Retry-After`` estimated from the queue length and the recent throughput.
* Tiers: tier 0 (``/internal``, auth, ``/me``) is never shed and may use ``reserve`` slots beyond the limit; tier 1 is everything else; tier 2 (hunts, reports, overview, exports, search)
  is refused first: while the gate is ``busy`` it is admitted only below half the limit, while ``overloaded`` not at all.

Everything runs on the event loop of one process: no locks. ``TP_ADAPTIVE_INFLIGHT=0`` freezes the limits at their maximum (the tiers and the wait cap still apply).
"""

from __future__ import annotations

import asyncio
import heapq
import itertools
import math
import statistics
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

TIER0_PREFIXES = ("/internal/v1/", "/v1/auth/", "/v1/me")
TIER2_PREFIXES = ("/v1/hunts/run", "/v1/hunts/executions/", "/v1/reports", "/v1/overview", "/v1/search", "/v1/admin/exports")
TIER2_SUFFIXES = ("/export", "/download")

MIN_SAMPLES = 5  # completed requests a window needs before its median means anything
BASELINE_SPAN_S = 60.0
SHRINK_FACTOR = 0.8
GROW_RATIO, SHRINK_RATIO = 1.5, 2.0
THROUGHPUT_SPAN_S = 5.0


def tier_of(path: str) -> int:
    """0 = never shed, 1 = normal, 2 = refused first under pressure."""
    if path.startswith(TIER0_PREFIXES):
        return 0
    if path.startswith(TIER2_PREFIXES) or path.endswith(TIER2_SUFFIXES):
        return 2
    return 1


class Shed(Exception):  # noqa: N818 - not an error: the request is refused on purpose
    def __init__(self, reason: str, tier: int, retry_after_s: int) -> None:
        super().__init__(reason)
        self.reason, self.tier, self.retry_after_s = reason, tier, retry_after_s


@dataclass
class Ticket:
    tier: int
    started: float
    waited_s: float = 0.0


class AdaptiveLimit:
    """The AIMD controller (pure: it only sees ``observe`` calls and the clock you give it)."""

    def __init__(self, min_limit: int, max_limit: int, *, wait_cap_s: float, window_s: float = 1.0, adaptive: bool = True,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.min_limit, self.max_limit = max(1, min(min_limit, max_limit)), max(1, max_limit)
        self.limit = self.max_limit
        self.wait_cap_s, self.window_s, self.adaptive, self._clock = wait_cap_s, window_s, adaptive, clock
        self._started = clock()
        self._holds: list[float] = []
        self._waits: list[float] = []
        self._queued = False
        self._shed = 0
        self._baselines: deque[tuple[float, float]] = deque()  # (window end, median hold)
        self._cooldown = 0
        self.overloaded = False  # the last window showed a long queue wait or the limit was cut
        self.slow = False  # the last window's median hold was well above the baseline

    # ------------------------------------------------------------ input
    def note_queued(self) -> None:
        self._queued = True

    def note_shed(self) -> None:
        """A request was refused at the wait cap: the slots are not freeing up. Counts even when NOTHING completes (a total stall has no hold times to look at)."""
        self._shed += 1

    def observe(self, hold_s: float, waited_s: float) -> None:
        self._holds.append(hold_s)
        self._waits.append(waited_s)
        self._maybe_roll()

    def tick(self) -> None:
        """Called by the gate on every admission too, so an idle process still rolls its windows (the limit recovers after the load is gone)."""
        self._maybe_roll()

    # ------------------------------------------------------------ the window
    def baseline(self) -> float | None:
        return min((m for _t, m in self._baselines), default=None)

    def _maybe_roll(self) -> None:
        now = self._clock()
        if now - self._started < self.window_s:
            return
        windows_elapsed = max(1, int((now - self._started) / self.window_s))
        self._started = now
        holds, waits, queued, shed = self._holds, self._waits, self._queued, self._shed
        self._holds, self._waits, self._queued, self._shed = [], [], False, 0
        while self._baselines and now - self._baselines[0][0] > BASELINE_SPAN_S:
            self._baselines.popleft()
        if self._cooldown > 0:
            self._cooldown = max(0, self._cooldown - windows_elapsed)
        if len(holds) < MIN_SAMPLES:
            self.slow = False
            self.overloaded = bool(shed) or (self.limit < self.max_limit and self.overloaded and queued)
            if shed and self.adaptive and self._cooldown == 0:
                self.limit = max(self.min_limit, int(self.limit * SHRINK_FACTOR))
                self._cooldown = 2
            elif not queued and self.limit < self.max_limit and self.adaptive:  # nothing is waiting: give a step back (recovery after the load is gone)
                self.limit = min(self.max_limit, self.limit + windows_elapsed)
            return
        median = statistics.median(holds)
        self._baselines.append((now, median))
        base = self.baseline() or median
        wait_p95 = sorted(waits)[int(0.95 * (len(waits) - 1))]
        self.slow = median > GROW_RATIO * base
        long_wait = wait_p95 > 0.5 * self.wait_cap_s or shed > 0
        self.overloaded = long_wait or (queued and median > SHRINK_RATIO * base)
        if not self.adaptive:
            return
        if self.overloaded and self._cooldown == 0:
            self.limit = max(self.min_limit, int(self.limit * SHRINK_FACTOR))
            self._cooldown = 2
        elif queued and median <= GROW_RATIO * base:
            self.limit = min(self.max_limit, self.limit + 1)
        elif not queued and self.limit < self.max_limit:
            self.limit = min(self.max_limit, self.limit + 1)

    @property
    def state(self) -> str:
        if self.overloaded or self.limit < self.max_limit and self.slow:
            return "overload"
        return "busy" if self.slow or self.limit < self.max_limit else "normal"


class Gate:
    """The slots of one pool. ``acquire`` returns a ``Ticket`` or raises ``Shed``; ``release`` frees the slot and admits the longest-waiting highest tier."""

    def __init__(self, name: str, *, min_limit: int, max_limit: int, wait_cap_s: float, reserve: int = 0, adaptive: bool = True, clock: Callable[[], float] = time.monotonic) -> None:
        self.name, self.wait_cap_s, self.reserve, self._clock = name, wait_cap_s, reserve, clock
        self.control = AdaptiveLimit(min_limit, max_limit, wait_cap_s=wait_cap_s, adaptive=adaptive, clock=clock)
        self.in_use = 0
        self._waiters: list[tuple[int, int, asyncio.Future[None]]] = []  # a heap of (tier, arrival number, future)
        self._seq = itertools.count()
        self._done: deque[float] = deque()  # completion times, for the throughput estimate

    # ------------------------------------------------------------ views
    @property
    def limit(self) -> int:
        return self.control.limit

    @property
    def queue_depth(self) -> int:
        return sum(1 for _t, _s, f in self._waiters if not f.done())

    def state(self) -> str:
        """normal | busy | overload: the controller's view, and busy as soon as anything is waiting."""
        st = self.control.state
        return "busy" if st == "normal" and self.queue_depth > 0 else st

    def _capacity_for(self, tier: int) -> int:
        return self.limit + (self.reserve if tier == 0 else 0)

    def retry_after_s(self) -> int:
        now = self._clock()
        while self._done and now - self._done[0] > THROUGHPUT_SPAN_S:
            self._done.popleft()
        throughput = max(1.0, len(self._done) / THROUGHPUT_SPAN_S)
        return max(1, min(10, math.ceil((self.queue_depth + 1) / throughput)))

    # ------------------------------------------------------------ admission
    async def acquire(self, tier: int) -> Ticket:
        self.control.tick()
        if tier == 2:
            state = self.state()
            if state == "overload":
                raise Shed("tier2_overload", tier, self.retry_after_s())
            if state == "busy" and self.in_use >= max(1, self.limit // 2):
                raise Shed("tier2_busy", tier, self.retry_after_s())
        now = self._clock()
        if self.in_use < self._capacity_for(tier) and not self._waiters_ahead(tier):
            self.in_use += 1
            return Ticket(tier, now)
        self.control.note_queued()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        entry = (tier, next(self._seq), fut)
        heapq.heappush(self._waiters, entry)
        try:
            await asyncio.wait_for(asyncio.shield(fut), timeout=self.wait_cap_s)
        except (TimeoutError, asyncio.CancelledError) as exc:
            if fut.done() and not fut.cancelled():  # the slot was handed over just as we gave up: it is ours, give it back
                self.in_use -= 1
                self._wake()
            else:
                fut.cancel()
            self._compact()
            if isinstance(exc, asyncio.CancelledError):
                raise
            self.control.note_shed()
            raise Shed("wait_cap", tier, self.retry_after_s()) from None
        waited = self._clock() - now
        return Ticket(tier, self._clock(), waited)

    def _waiters_ahead(self, tier: int) -> bool:
        return any(t <= tier and not f.done() for t, _s, f in self._waiters)

    def release(self, ticket: Ticket) -> None:
        now = self._clock()
        self.in_use -= 1
        self._done.append(now)
        while self._done and now - self._done[0] > THROUGHPUT_SPAN_S:
            self._done.popleft()
        self.control.observe(now - ticket.started, ticket.waited_s)
        self._wake()

    def _wake(self) -> None:
        while self._waiters:
            tier, _seq, fut = self._waiters[0]
            if fut.done():  # cancelled or timed out
                heapq.heappop(self._waiters)
                continue
            if self.in_use >= self._capacity_for(tier):
                return
            heapq.heappop(self._waiters)
            self.in_use += 1
            fut.set_result(None)

    def _compact(self) -> None:
        if len(self._waiters) > 64 and all(f.done() for _t, _s, f in self._waiters):
            self._waiters.clear()
        else:
            self._waiters = [w for w in self._waiters if not w[2].done()]
            heapq.heapify(self._waiters)
