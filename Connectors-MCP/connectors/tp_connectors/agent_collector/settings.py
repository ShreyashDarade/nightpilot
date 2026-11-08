"""Collector configuration: environment only. Secrets are read from files (never from the environment or the command line) and never logged."""

from __future__ import annotations

import ipaddress
import os
import socket
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class CollectorSettings:
    api_url: str
    email: str
    password_file: str
    ca_file: str | None = None
    signing_secret_file: str | None = None  # the tenant's ingest signing secret (webhook connector), when signed ingest is on
    collector_id: str = field(default_factory=socket.gethostname)
    state_dir: Path = Path("/state")
    health_host: str = "127.0.0.1"  # the health endpoint answers inside the container only; set TP_COLLECTOR_HEALTH_HOST to the container's address (or 0.0.0.0) for an orchestrator probe from outside
    health_port: int = 8099
    docker_url: str | None = None  # http://docker-socket-proxy:2375 (DOCKER_HOST=tcp://...); None = the docker producer is off
    docker_scope: str = "labelled"  # labelled: only containers that carry an agent label; all: every container
    docker_actions: tuple[str, ...] = ("create", "start", "exec_create")
    docker_lookback_s: int = 0  # first start only: how far back to read; 0 = from now
    egress_log: str | None = None  # path of the gateway's sni access log; None = off
    egress_clients: tuple[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str], ...] = ()  # client address/CIDR -> agent name, most specific first
    egress_start: str = "end"  # first start only: end | beginning
    batch_events: int = 200
    batch_bytes: int = 512 * 1024
    flush_s: float = 2.0
    queue_max: int = 5000
    heartbeat_s: float = 30.0
    request_timeout_s: float = 30.0

    def read_password(self) -> str:
        return _read_secret(self.password_file, "password file")

    def read_signing_secret(self) -> str | None:
        return _read_secret(self.signing_secret_file, "signing secret file") if self.signing_secret_file else None


def _read_secret(path: str, what: str) -> str:
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(f"cannot read the {what} ({type(exc).__name__})") from None
    if not text:
        raise ConfigError(f"the {what} is empty")
    return text


def parse_clients(spec: str) -> tuple[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str], ...]:
    """``172.30.0.0/24=triagepilot-worker,172.30.1.7=other`` -> networks (most specific first). A bare address is a /32 (or /128)."""
    out: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    for part in (p.strip() for p in spec.split(",")):
        if not part:
            continue
        net, sep, name = part.partition("=")
        if not sep or not name.strip():
            raise ConfigError(f"TP_COLLECTOR_EGRESS_CLIENTS entry {part[:60]!r} must be <address-or-cidr>=<agent name>")
        try:
            out.append((ipaddress.ip_network(net.strip(), strict=False), name.strip()))
        except ValueError:
            raise ConfigError(f"TP_COLLECTOR_EGRESS_CLIENTS: {net.strip()[:60]!r} is not an address or CIDR") from None
    out.sort(key=lambda x: -x[0].prefixlen)
    return tuple(out)


def _docker_url(host: str) -> str:
    u = urlparse(host)
    if u.scheme != "tcp" or not u.hostname:
        raise ConfigError("DOCKER_HOST must be tcp://<socket proxy>:<port>: the collector never opens the Docker socket itself")
    return f"http://{u.hostname}:{u.port or 2375}"


def load_settings(env: Mapping[str, str] | None = None) -> CollectorSettings:
    e = os.environ if env is None else env
    api = (e.get("TP_COLLECTOR_API_URL") or "").strip().rstrip("/")
    if not api.startswith(("http://", "https://")):
        raise ConfigError("TP_COLLECTOR_API_URL must be the API's http(s) URL")
    if api.startswith("http://") and (e.get("TP_COLLECTOR_ALLOW_HTTP") or "").strip().lower() not in ("1", "true", "yes"):
        raise ConfigError("TP_COLLECTOR_API_URL is plain http: the service account's password would travel in clear text. Use https, or set TP_COLLECTOR_ALLOW_HTTP=1 for a development stack")
    email, pw = (e.get("TP_COLLECTOR_EMAIL") or "").strip(), (e.get("TP_COLLECTOR_PASSWORD_FILE") or "").strip()
    if not email or not pw:
        raise ConfigError("TP_COLLECTOR_EMAIL and TP_COLLECTOR_PASSWORD_FILE are required (a dedicated service user)")
    scope = (e.get("TP_COLLECTOR_DOCKER_SCOPE") or "labelled").strip().lower()
    if scope not in ("labelled", "all"):
        raise ConfigError("TP_COLLECTOR_DOCKER_SCOPE must be labelled or all")
    start = (e.get("TP_COLLECTOR_EGRESS_START") or "end").strip().lower()
    if start not in ("end", "beginning"):
        raise ConfigError("TP_COLLECTOR_EGRESS_START must be end or beginning")
    actions = tuple(a.strip() for a in (e.get("TP_COLLECTOR_DOCKER_ACTIONS") or "create,start,exec_create").split(",") if a.strip())
    docker_host = (e.get("DOCKER_HOST") or "").strip()
    egress = (e.get("TP_COLLECTOR_EGRESS_LOG") or "").strip() or None
    if not docker_host and not egress:
        raise ConfigError("nothing to collect: set DOCKER_HOST (socket proxy) and/or TP_COLLECTOR_EGRESS_LOG")

    def num(name: str, default: float, low: float, high: float) -> float:
        raw = e.get(name)
        try:
            v = float(raw) if raw not in (None, "") else default
        except ValueError:
            raise ConfigError(f"{name} must be a number") from None
        if not low <= v <= high:
            raise ConfigError(f"{name} must be between {low:g} and {high:g}")
        return v

    return CollectorSettings(
        api_url=api, email=email, password_file=pw, ca_file=(e.get("TP_COLLECTOR_CA_FILE") or "").strip() or None,
        signing_secret_file=(e.get("TP_COLLECTOR_SIGNING_SECRET_FILE") or "").strip() or None,
        collector_id=(e.get("TP_COLLECTOR_ID") or socket.gethostname()).strip()[:64],
        state_dir=Path(e.get("TP_COLLECTOR_STATE_DIR") or "/state"), health_host=(e.get("TP_COLLECTOR_HEALTH_HOST") or "127.0.0.1").strip(), health_port=int(num("TP_COLLECTOR_HEALTH_PORT", 8099, 1, 65535)),
        docker_url=_docker_url(docker_host) if docker_host else None, docker_scope=scope, docker_actions=actions,
        docker_lookback_s=int(num("TP_COLLECTOR_DOCKER_LOOKBACK_S", 0, 0, 86400)), egress_log=egress, egress_clients=parse_clients(e.get("TP_COLLECTOR_EGRESS_CLIENTS") or ""),
        egress_start=start, batch_events=int(num("TP_COLLECTOR_BATCH_EVENTS", 200, 1, 1000)), batch_bytes=int(num("TP_COLLECTOR_BATCH_BYTES", 512 * 1024, 4096, 4 * 1024 * 1024)),
        flush_s=num("TP_COLLECTOR_FLUSH_S", 2.0, 0.1, 60), queue_max=int(num("TP_COLLECTOR_QUEUE_MAX", 5000, 10, 100000)),
        heartbeat_s=num("TP_COLLECTOR_HEARTBEAT_S", 30.0, 5, 300), request_timeout_s=num("TP_COLLECTOR_REQUEST_TIMEOUT_S", 30.0, 2, 300),
    )
