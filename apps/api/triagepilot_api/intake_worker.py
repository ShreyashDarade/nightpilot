"""Stand-alone intake consumer: ``python -m triagepilot_api.intake_worker`` (the same image as the API; run N of them next to it, with ``TP_INTAKE_CONSUMERS=0`` on the API).

Same code as the in-process consumer (``intake.IntakeConsumer``); it also sweeps accepted-but-unqueued events. Stops cleanly on SIGINT/SIGTERM after the batch in hand."""

from __future__ import annotations

import logging
import signal
import threading

from . import intake
from .config import get_settings
from .db.base import init_engine


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    s = get_settings()
    init_engine(s)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    n = max(1, s.intake_consumers)
    logging.getLogger("triagepilot.intake").info("intake worker started: %s consumer thread(s)", n)
    threads = intake.start_consumers(stop, n)
    while not stop.wait(15.0):
        try:
            intake.sweep()
        except Exception:  # noqa: BLE001
            logging.getLogger("triagepilot.intake").error("intake sweep failed", exc_info=True)
    for t in threads:
        t.join(timeout=30)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
