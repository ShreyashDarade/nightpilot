"""How to read and show model cost. `cost_usd` is None for a call whose price is unknown (it was NOT free), 0.0 only for calls that
cost nothing (the deterministic provider). Summing None as 0 would show "$0" for a paid call, so totals carry a `complete` flag and
every display goes through `label`."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from triagepilot_schemas import ModelUsage


@dataclass(frozen=True)
class CostSummary:
    total_usd: float  # sum of the calls whose price is known: a LOWER BOUND when `complete` is False
    complete: bool  # False if any call had an unknown price
    unmetered_calls: int
    label: str  # "$0.0017", "unmetered", or "at least $0.0017 (2 call(s) unmetered)"


def _money(v: float) -> str:
    return f"${v:.4f}".rstrip("0").rstrip(".") if v else "$0"


def cost_summary(usages: Iterable[ModelUsage]) -> CostSummary:
    rows = list(usages)
    unknown = sum(1 for u in rows if u.cost_usd is None)
    total = round(sum(u.cost_usd for u in rows if u.cost_usd is not None), 6)
    priced_hosted = sum(1 for u in rows if u.cost_usd is not None and u.provider != "deterministic")
    if not unknown:
        return CostSummary(total, True, 0, _money(total))
    if not priced_hosted:  # only unknown-price calls plus free deterministic rows: there is no known amount to show
        return CostSummary(total, False, unknown, "unmetered")
    return CostSummary(total, False, unknown, f"at least {_money(total)} ({unknown} call(s) unmetered)")
