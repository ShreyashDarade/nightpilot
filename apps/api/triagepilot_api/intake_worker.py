"""Stand-alone intake consumer: ``python -m triagepilot_api.intake_worker`` (the same image as the API; run N of them next to it, with ``TP_INTAKE_CONSUMERS=0`` on the API).

Same code as the in-process consumer (``intake.IntakeConsumer``); it also sweeps accepted-but-unqueued events. Stops cleanly on SIGINT/SIGTERM after the batch in hand."""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading

from . import intake
from .config import get_settings
from .db.base import init_engine


def healthcheck(max_age_s: int = 60) -> int:
    """Container health check: ``python -m triagepilot_api.intake_worker --healthcheck`` exits 0 when the consumer loop has polled within ``max_age_s`` seconds
    (heartbeat file ``TP_INTAKE_HEARTBEAT_FILE``, default /tmp/tp-intake.heartbeat)."""
    import os
    import time

    path = os.environ.get("TP_INTAKE_HEARTBEAT_FILE", "/tmp/tp-intake.heartbeat")  # noqa: S108 - a heartbeat file, nothing secret
    try:
        with open(path, encoding="utf-8") as fh:
            return 0 if time.time() - int(fh.read().strip() or 0) <= max_age_s else 1
    except (OSError, ValueError):
        return 1


def main() -> int:
    if "--healthcheck" in sys.argv[1:]:
        return healthcheck()
    os.environ.setdefault("TP_INTAKE_HEARTBEAT_FILE", "/tmp/tp-intake.heartbeat")  # noqa: S108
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
