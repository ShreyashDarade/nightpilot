"""``python -m evals.perf.burn <n> <seconds>``: n busy-loop processes for at most <seconds>, a stand-in for the CPU other containers use on a shared host.

The contention measurement behind evals/reports/sizing_model.md: run the same ``pg_driver`` curve with no burner and with n burners and compare CPU per event (6 burners on a 12-logical /
6-physical-core laptop gave x2.3-2.5). Start it in its own terminal (or in the background), start the curve a few seconds later, and stop it when the curve is done (it ends by itself after
<seconds>; kill the python processes that run ``evals.perf.burn`` to end it sooner).
"""

import multiprocessing as mp
import sys
import time


def spin(deadline: float) -> None:
    x = 0
    while time.time() < deadline:
        x = (x * 1103515245 + 12345) % 2147483648


def main(n: int, seconds: float) -> None:
    end = time.time() + seconds
    procs = [mp.Process(target=spin, args=(end,)) for _ in range(n)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()


if __name__ == "__main__":
    main(int(sys.argv[1]), float(sys.argv[2]))
