"""``python -m triagepilot.connectors.agent_collector``: build the collector from the environment and run until SIGTERM / SIGINT."""

from __future__ import annotations

import logging
import signal
import sys
import threading

import httpx

from . import VERSION
from .api import ApiClient
from .cursors import CursorStore
from .docker_source import DockerSource
from .egress_source import EgressSource
from .health import serve
from .runtime import Collector, Source
from .settings import ConfigError, load_settings


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # httpx logs full request URLs
    log = logging.getLogger("tp.agent_collector")
    try:
        s = load_settings()
        s.read_password()  # fail at start, not at the first batch, when the credential file is missing
        s.read_signing_secret()
    except ConfigError as exc:
        log.error("configuration: %s", exc)
        return 2
    http = httpx.Client(base_url=s.api_url, verify=s.ca_file or True, timeout=s.request_timeout_s)
    api = ApiClient(http, email=s.email, read_password=s.read_password, read_signing_secret=lambda: s.read_signing_secret())
    cursors = CursorStore(s.state_dir)
    sources: list[Source] = []
    if s.docker_url:
        sources.append(DockerSource(s.docker_url, scope=s.docker_scope, actions=s.docker_actions, lookback_s=s.docker_lookback_s, cursor=cursors.get("docker")))
    if s.egress_log:
        sources.append(EgressSource(s.egress_log, clients=s.egress_clients, start=s.egress_start, cursor=cursors.get("egress_gateway")))
    collector = Collector(s, api, sources, cursors, version=VERSION)
    server = serve(collector, s.health_host, s.health_port)
    done = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: done.set())
    collector.start()
    log.info("agent collector %s started: producers %s; health on :%d", VERSION, ", ".join(x.name for x in sources), s.health_port)
    done.wait()
    log.info("stopping")
    collector.shutdown()
    server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
