"""The agent-telemetry collector: ships what AI agents (and the platform running them) really did into intake as source ``agent``.

Two real producers, one shipper:

* Docker daemon events (container create / start / exec) read from ``GET /events`` of a Docker *socket proxy* that allows nothing else (never the daemon socket itself);
* the egress gateway's ``sni`` access log (a log file on a read-only shared volume).

The product's own audit stream is NOT read here: decoy trips already reach the detectors in-process (``intake.pipeline``), a second feed would count them twice.

Run: ``python -m triagepilot.connectors.agent_collector`` (configuration from the environment, see :mod:`.settings`; deploy notes in DEPLOY.txt).
"""

from .runtime import Collector
from .settings import CollectorSettings, load_settings

VERSION = "agent-collector-1.0.0"

__all__ = ["VERSION", "Collector", "CollectorSettings", "load_settings"]
