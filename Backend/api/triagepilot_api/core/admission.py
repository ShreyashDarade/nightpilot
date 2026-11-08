"""Admission control: how many requests a process serves at once, and which ones are refused first when it cannot keep up (gate r10: overload that does not recover).

Why the old fixed budget failed. One API process runs about one core of Python, so 14 requests served at once do not finish sooner than 4 would: they share the same CPU and the same
GIL 14 ways, each lives 14x longer, each holds a database connection and an open transaction, and the ones that queued up to 5 s for a slot are then served late. A host that is already
saturated makes every process cost ~2.4x the CPU, so nominal load again needs more than the host has, and nothing in the system sheds: a metastable overload. A request refused with a
503 costs ~1 ms of CPU against ~25 ms for a read, so refusing work is what lets the host fall back below the knee.

What this module does, per pool (``console``, ``ingest``, ``internal``):

* ``AdaptiveLimit``: a gradient controller (Netflix "Gradient2" style) for the number of requests served at once. Its only signal is how long requests HOLD a slot compared with a baseline
  taken from CALM windows (nothing queued, limit at its maximum). Once a second: ``gradient = clamp(baseline / median hold, 0.5, 1)``, and 1 inside a dead band up to 1.5x the baseline;
  ``limit <- 0.8 limit + 0.2 (limit x gradient + sqrt(limit))``. With healthy hold times the limit GROWS (by about sqrt(limit) x 0.2 a window) whether or not requests are queued, because a
  queue with healthy hold times means the limit is too LOW; with holds at 1.5x the baseline it settles near 9, at 2x near 4, never at a floor by accident. Queue waits and refusals are
  deliberately NOT inputs: they follow from the limit itself, and cutting the limit because requests wait only makes them wait longer (the first version did, r12).
* ``Gate``: the slots, a wait queue ordered by tier then arrival, a DOOR CHECK (a request is refused at once when the queue ahead of it already implies a wait beyond
  its budget, ``(queued + 1) x recent hold / limit``: 0.25 s for tier 2, 1 s for tier 1 on the console, since a normal read that waits a second is better than a refusal), the wait CAP as a backstop, and a ``Retry-After`` estimated from the queue and the recent throughput.
* Tiers: tier 0 (``/internal``, auth, ``/me``) is never shed and may use ``reserve`` slots beyond the limit; tier 1 is everything else; tier 2 (hunts, reports, overview, exports, search)
  is refused first, from the INSTANTANEOUS state (no sticky flag): while requests are queueing it is admitted only below half the limit, while the queue is long or the holds are inflated
  not at all, except that one tier 2 request is always admitted when none is in flight (the console keeps a trickle of overview and soc-metrics).

Everything runs on the event loop of one process: no locks. ``TP_ADAPTIVE_INFLIGHT=0`` freezes the limits at their maximum (the tiers, the door check and the wait cap still apply).
"""

from __future__ import annotations

import asyncio
import heapq
import itertools
import logging
import math
import statistics
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

log = logging.getLogger("triagepilot.admission")

TIER0_PREFIXES = ("/internal/v1/", "/v1/auth/", "/v1/me")
TIER2_PREFIXES = ("/csp-report", "/v1/hunts/run", "/v1/hunts/executions/", "/v1/reports", "/v1/overview", "/v1/search", "/v1/admin/exports")
TIER2_SUFFIXES = ("/export", "/download")

MIN_HOLD_S = 0.001  # no hold time (and no baseline) is ever below this: a coarse clock reports 0.0 for a fast request and a ratio against 0 is meaningless
MIN_SAMPLES = 5  # completed requests a window needs before its median means anything
GROW_RATIO, SHRINK_RATIO = 1.5, 2.0  # the dead band ends at 1.5x the baseline; 2x counts as inflated
SMOOTHING = 0.2  # how far one window moves the limit towards its target
BASELINE_RISE = 1.05  # a calm window may raise the baseline by at most 5%: a slower steady state is learned, a saturated window is not
BASELINE_FALL = 0.5  # and pulls it down at once (the baseline is a floor-ish estimate of an unloaded hold time)
HOLD_ALPHA = 0.1  # EWMA of recent hold times, for the door check
THROUGHPUT_SPAN_S = 5.0
MAX_IDLE_CATCHUP = 20  # windows of idle growth applied after a long pause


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


_ticket_ids = itertools.count()


@dataclass
class Ticket:
    tier: int
    started: float
    waited_s: float = 0.0
    id: int = field(default_factory=lambda: next(_ticket_ids))


class AdaptiveLimit:
    """The gradient controller (pure: it only sees ``observe`` / ``tick`` calls and the clock you give it)."""

    def __init__(self, min_limit: int, max_limit: int, *, window_s: float = 1.0, adaptive: bool = True, clock: Callable[[], float] = time.perf_counter,
                 wait_cap_s: float | None = None) -> None:
        self.min_limit, self.max_limit = max(1, min(min_limit, max_limit)), max(1, max_limit)
        self._limit = float(self.max_limit)
        self.window_s, self.adaptive, self._clock = window_s, adaptive, clock
        self.wait_cap_s = wait_cap_s  # (informational: waits are no longer an input)
        self._started = clock()
        self._holds: list[float] = []
        self._queued = False
        self._shed = 0
        self._base: float | None = None
        self.ratio: float | None = None  # the last window's median hold over the baseline (None: no information)
        self.hold_estimate: float | None = None  # EWMA of recent hold times

    # ------------------------------------------------------------ views
    @property
    def limit(self) -> int:
        return max(self.min_limit, min(self.max_limit, int(round(self._limit))))

    @limit.setter
    def limit(self, value: float) -> None:
        self._limit = float(max(self.min_limit, min(self.max_limit, value)))

    def baseline(self) -> float | None:
        return self._base

    @property
    def inflated(self) -> bool:
        """The last window's holds were at least 2x the baseline: the process is past its knee."""
        return self.ratio is not None and self.ratio >= SHRINK_RATIO

    # ------------------------------------------------------------ input
    def note_queued(self) -> None:
        self._queued = True

    def note_shed(self) -> None:
        """Counted for the record; refusals are NOT a control input."""
        self._shed += 1

    def observe(self, hold_s: float, waited_s: float = 0.0) -> None:  # noqa: ARG002 - the wait is not an input (see the module docstring)
        hold_s = max(hold_s, MIN_HOLD_S)
        self._holds.append(hold_s)
        self.hold_estimate = hold_s if self.hold_estimate is None else (1 - HOLD_ALPHA) * self.hold_estimate + HOLD_ALPHA * hold_s
        self._maybe_roll(0.0)

    def tick(self, oldest_active_s: float = 0.0) -> None:  # noqa: D417
        """Called by the gate on every admission too, so an idle process still rolls its windows (the limit recovers after the load is gone).
        ``oldest_active_s``: age of the oldest request still holding a slot, a lower bound for hold times when NOTHING completes (a stall)."""
        self._maybe_roll(oldest_active_s)

    # ------------------------------------------------------------ the window
    def _maybe_roll(self, oldest_active_s: float) -> None:
        now = self._clock()
        if now - self._started < self.window_s:
            return
        windows = max(1, int((now - self._started) / self.window_s))
        self._started = now
        holds, queued = self._holds, self._queued
        self._holds, self._queued, self._shed = [], False, 0
        median: float | None = None
        if len(holds) >= MIN_SAMPLES:
            median = max(statistics.median(holds), MIN_HOLD_S)
            if not queued and self._limit >= self.max_limit - 1e-9:  # a calm window: the only kind that teaches the baseline
                if self._base is None:
                    self._base = median
                elif median <= self._base:
                    self._base = (1 - BASELINE_FALL) * self._base + BASELINE_FALL * median
                else:
                    self._base = min(median, self._base * BASELINE_RISE)
        elif self._base is not None and queued and oldest_active_s > SHRINK_RATIO * self._base:
            median = max(oldest_active_s, MIN_HOLD_S)  # nothing finished but requests have been inside for a long time: a stall (a censored hold time)
        if median is None or self._base is None:
            self.ratio, gradient = None, 1.0
        else:
            self.ratio = median / self._base
            gradient = 1.0 if self.ratio <= GROW_RATIO else max(0.5, min(1.0, 1.0 / self.ratio))
        if not self.adaptive:
            return
        self._step(gradient)
        for _ in range(min(windows - 1, MAX_IDLE_CATCHUP)):  # windows that passed with no requests at all: nothing slow about them
            self._step(1.0)

    def _step(self, gradient: float) -> None:
        target = self._limit * gradient + math.sqrt(self._limit)
        self._limit = max(float(self.min_limit), min(float(self.max_limit), (1 - SMOOTHING) * self._limit + SMOOTHING * target))


class Gate:
    """The slots of one pool. ``acquire`` returns a ``Ticket`` or raises ``Shed``; ``release`` frees the slot and admits the longest-waiting highest tier."""

    def __init__(self, name: str, *, min_limit: int, max_limit: int, wait_cap_s: float, reserve: int = 0, adaptive: bool = True, queue_budget_s: float = 0.0,
                 queue_budget_tier1_s: float | None = None, clock: Callable[[], float] = time.perf_counter) -> None:
        self.name, self.wait_cap_s, self.reserve, self.queue_budget_s, self._clock = name, wait_cap_s, reserve, queue_budget_s, clock
        self.queue_budget_tier1_s = queue_budget_s if queue_budget_tier1_s is None else queue_budget_tier1_s  # tier 1 may be allowed a longer queue than the deferrable tier
        self.control = AdaptiveLimit(min_limit, max_limit, adaptive=adaptive, clock=clock, wait_cap_s=wait_cap_s)
        self.in_use = 0
        self._tier2_in_use = 0
        self._active: dict[int, float] = {}  # ticket id -> start
        self._waiters: list[tuple[int, int, asyncio.Future[None]]] = []  # a heap of (tier, arrival number, future)
        self._seq = itertools.count()
        self._done: deque[float] = deque()  # completion times, for the throughput estimate
        self._last_control_error = -1e9

    # ------------------------------------------------------------ views
    @property
    def limit(self) -> int:
        return self.control.limit

    @property
    def queue_depth(self) -> int:
        return sum(1 for _t, _s, f in self._waiters if not f.done())

    def state(self) -> str:
        """normal | busy | overload, from NOW: busy while anyone waits for a slot; overload while the queue is half the limit (or more) or requests are queueing and the holds are inflated."""
        q = self.queue_depth
        if q >= max(2, self.limit // 2) or (q > 0 and self.control.inflated):
            return "overload"
        return "busy" if q > 0 else "normal"

    def estimated_wait_s(self) -> float | None:
        """How long a request joining the queue now would wait for a slot (None until a hold time has been seen)."""
        hold = self.control.hold_estimate
        return None if hold is None else (self.queue_depth + 1) * hold / max(1, self.limit)

    def _capacity_for(self, tier: int) -> int:
        return self.limit + (self.reserve if tier == 0 else 0)

    def _oldest_active_s(self) -> float:
        return (self._clock() - min(self._active.values())) if self._active else 0.0

    def retry_after_s(self) -> int:
        now = self._clock()
        while self._done and now - self._done[0] > THROUGHPUT_SPAN_S:
            self._done.popleft()
        throughput = max(1.0, len(self._done) / THROUGHPUT_SPAN_S)
        return max(1, min(10, math.ceil((self.queue_depth + 1) / throughput)))

    # ------------------------------------------------------------ admission
    async def acquire(self, tier: int) -> Ticket:
        self._control(self.control.tick, self._oldest_active_s())
        if tier == 2 and (self._tier2_in_use > 0 or self._tier2_waiting()):  # (the first tier 2 request is always let through to its slot or its queue: the console's trickle)
            state = self.state()
            if state == "overload":
                raise Shed("tier2_overload", tier, self.retry_after_s())
            if state == "busy" and self.in_use >= max(1, self.limit // 2):
                raise Shed("tier2_busy", tier, self.retry_after_s())
        now = self._clock()
        if self.in_use < self._capacity_for(tier) and not self._waiters_ahead(tier):
            return self._admit(tier, now, 0.0)
        budget = self.queue_budget_tier1_s if tier == 1 else self.queue_budget_s  # (tier 2 and the rest use the base budget)
        if tier != 0 and budget > 0:  # the door check: do not queue what is already going to wait too long
            est = self.estimated_wait_s()
            if est is not None and est > budget:
                self.control.note_shed()
                raise Shed("queue_full", tier, self.retry_after_s())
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
        return self._admit(tier, self._clock(), waited, counted=True)

    def _control(self, fn: Callable[..., None], *args: float) -> None:
        """The controller only ADVISES: an error in it must never fail a request or leak a slot, so it is logged (once a minute) and the gate carries on with the limit it has."""
        try:
            fn(*args)
        except Exception:  # noqa: BLE001
            now = time.monotonic()
            if now - self._last_control_error > 60.0:
                self._last_control_error = now
                log.error("admission controller error (the limit stays where it is)", exc_info=True)

    def _admit(self, tier: int, started: float, waited: float, *, counted: bool = False) -> Ticket:
        if not counted:
            self.in_use += 1
        ticket = Ticket(tier, started, waited)
        self._active[ticket.id] = started
        if tier == 2:
            self._tier2_in_use += 1
        return ticket

    def _tier2_waiting(self) -> bool:
        return any(t == 2 and not f.done() for t, _s, f in self._waiters)

    def _waiters_ahead(self, tier: int) -> bool:
        return any(t <= tier and not f.done() for t, _s, f in self._waiters)

    def release(self, ticket: Ticket) -> None:
        now = self._clock()
        self.in_use -= 1
        self._active.pop(ticket.id, None)
        if ticket.tier == 2:
            self._tier2_in_use -= 1
        self._done.append(now)
        while self._done and now - self._done[0] > THROUGHPUT_SPAN_S:
            self._done.popleft()
        self._control(self.control.observe, now - ticket.started, ticket.waited_s)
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
