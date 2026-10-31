"""``python -m evals.perf.summarise <output> [<output> ...] [--block 5]``: tables from the output of ``evals.perf.pg_driver`` runs.

One file: CPU / wall per event and the turn length per block of steps (a step is 1,000 events, i.e. 500 per tenant), and, when the run used a paired option (VARIANT lines: CHUNK_CYCLE or
LRU_TOGGLE), the same per arm. Several files (for example a run without a burner and runs with ``evals.perf.burn``): the blocks side by side with the ratio to the first file.
"""

from __future__ import annotations

import re
import statistics
import sys
from collections import defaultdict


def parse(path: str) -> dict[int, dict]:
    steps: dict[int, dict] = {}
    cur = None
    arm = None
    n = 0
    with open(path, encoding="utf-8") as f:
        for ln in f:
            m = re.match(r"VARIANT step (\d+): (.*)", ln)
            if m:
                arm = m.group(2)
                cur = int(m.group(1))
                steps.setdefault(cur, {})["arm"] = arm
                continue
            m = re.search(r"CONSUME : +([\d.]+) ms wall/event.*?([\d.]+) ms CPU/event", ln)
            if m:
                n += 1
                cur = (
                    cur
                    if cur is not None
                    and cur not in steps
                    or steps.get(cur, {}).get("cpu") is None
                    and cur is not None
                    else n
                )
                st = steps.setdefault(cur, {})
                st["wall"], st["cpu"] = float(m.group(1)), float(m.group(2))
                continue
            m = re.search(r"turn_wall_s p50/p95/max ([\d.]+)/([\d.]+)/([\d.]+)", ln)
            if m and cur is not None:
                steps.setdefault(cur, {})["t50"], steps[cur]["t95"], steps[cur]["tmax"] = map(
                    float, m.groups()
                )
            if ln.startswith("STEP"):
                cur = None
    return {k: v for k, v in steps.items() if "cpu" in v}


def block(steps: dict[int, dict], lo: int, hi: int, arm: str | None = None) -> dict | None:
    rows = [v for k, v in steps.items() if lo <= k <= hi and (arm is None or v.get("arm") == arm)]
    if not rows:
        return None
    return {
        "n": len(rows),
        "wall": statistics.mean(r["wall"] for r in rows),
        "cpu": statistics.mean(r["cpu"] for r in rows),
        "t95": statistics.mean(r["t95"] for r in rows) if all("t95" in r for r in rows) else float("nan"),
    }


def main(argv: list[str]) -> int:
    width = 5
    if "--block" in argv:
        i = argv.index("--block")
        width = int(argv[i + 1])
        argv = argv[:i] + argv[i + 2 :]
    files = [parse(p) for p in argv]
    if not files or not files[0]:
        print(__doc__)
        return 2
    last = max(max(f) for f in files if f)
    print(
        f"blocks of {width} steps (1 step = 1,000 events, 500 per tenant); CPU and wall are ms per event, t95 is the write turn's p95 in seconds"
    )
    for lo in range(1, last + 1, width):
        hi = lo + width - 1
        base = block(files[0], lo, hi)
        cells = []
        for i, f in enumerate(files):
            b = block(f, lo, hi)
            if b is None:
                continue
            ratio = f" x{b['cpu'] / base['cpu']:.2f}" if i and base else ""
            cells.append(
                f"[{i}] cpu {b['cpu']:5.1f}{ratio} wall {b['wall']:5.1f} t95 {b['t95']:.2f}s (n={b['n']})"
            )
        if cells:
            print(f"steps {lo:3d}-{hi:3d}: " + " | ".join(cells))
    arms = defaultdict(list)
    for v in files[0].values():
        if v.get("arm"):
            arms[v["arm"]].append(v)
    if len(arms) > 1:
        print("per arm of the paired option (first file):")
        for arm, rows in sorted(arms.items()):
            print(
                f"  {arm:34s} n={len(rows):3d} cpu {statistics.mean(r['cpu'] for r in rows):5.1f} wall {statistics.mean(r['wall'] for r in rows):5.1f}"
                + (
                    f" t95 {statistics.mean(r['t95'] for r in rows):.2f}s"
                    if all("t95" in r for r in rows)
                    else ""
                )
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
