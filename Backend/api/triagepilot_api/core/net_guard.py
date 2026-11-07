"""Outbound URL guard (SSRF defence) for EVERY request this API makes to a configurable destination: connectors, webhooks, notification
channels, audit sinks, the OIDC IdP, the SOAR bridge.

* Only http/https, no credentials in the URL, a real hostname or IP.
* The destination is resolved HERE and every resolved address must be public. Loopback, RFC1918, link-local, CGNAT, multicast, reserved and
  the cloud metadata addresses (169.254.169.254, fd00:ec2::254, 100.100.100.200) are refused. IPv4-mapped IPv6 is unwrapped first.
* Private/internal destinations are allowed only when explicitly named in ``TP_OUTBOUND_ALLOW`` (hostnames or CIDRs, e.g. an internal Wazuh at
  ``wazuh.corp.internal`` or ``10.20.0.0/16``). The metadata addresses are NEVER allowed, even then. dev/test default to allowing private
  ranges so local stand-ins work; prod denies unless allow-listed (and requires https for public hosts).
* The connection is made to the address that was validated (pinned: the Host header and TLS SNI keep the original name), so a DNS answer that
  changes between check and use (rebinding) cannot reach an internal address. Redirects are never followed automatically: each hop is re-checked.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
from collections import OrderedDict
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from triagepilot_api.core.config import Settings, get_settings

_METADATA = [ipaddress.ip_network(n) for n in ("169.254.0.0/16", "fd00:ec2::/32", "100.100.100.200/32", "192.0.0.192/32")]
_NEVER_PUBLIC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "64:ff9b::/96",
)]
MAX_REDIRECTS = 3


class OutboundBlocked(Exception):
    """The destination is not allowed. ``reason`` is machine readable and safe to audit (never contains the full URL)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    ip: str


def _normalize(ip: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _allow_entries(s: Settings) -> tuple[list[ipaddress._BaseNetwork], set[str]]:
    nets: list[ipaddress._BaseNetwork] = []
    hosts: set[str] = set()
    for raw in (s.outbound_allow or "").split(","):
        raw = raw.strip().lower()
        if not raw:
            continue
        try:
            nets.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            hosts.add(raw)
    return nets, hosts


def _private_allowed_by_default(s: Settings) -> bool:
    return s.outbound_allow_private if s.outbound_allow_private is not None else s.env != "prod"


def classify(ip_text: str, host: str, s: Settings | None = None) -> str | None:
    """None = may connect; otherwise the reason it is refused."""
    s = s or get_settings()
    ip = _normalize(ipaddress.ip_address(ip_text))
    if any(ip in n for n in _METADATA):
        return "metadata_address"  # never allowed, whatever the allow-list says
    if not any(ip in n for n in _NEVER_PUBLIC) and ip.is_global:
        return None
    nets, hosts = _allow_entries(s)
    if host.lower() in hosts or any(ip in n for n in nets):
        return None
    if _private_allowed_by_default(s):
        return None
    return "private_address"


def resolve(host: str, port: int) -> list[str]:
    """DNS (a seam for tests). Returns every address the name resolves to."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise OutboundBlocked("unresolvable") from None
    return sorted({i[4][0] for i in infos})


def check_url(url: str, settings: Settings | None = None) -> Target:
    try:
        return _check_url(url, settings)
    except OutboundBlocked as e:
        from triagepilot_api.core import metrics

        metrics.OUTBOUND_BLOCKED.labels(e.reason).inc()
        raise


def _check_url(url: str, settings: Settings | None = None) -> Target:
    s = settings or get_settings()
    try:
        u = urlparse(url)
        port = u.port
    except ValueError:
        raise OutboundBlocked("malformed_url") from None
    if u.scheme not in ("http", "https"):
        raise OutboundBlocked("scheme_not_allowed")
    if u.username or u.password:
        raise OutboundBlocked("credentials_in_url")
    host = u.hostname
    if not host:
        raise OutboundBlocked("no_host")
    port = port or (443 if u.scheme == "https" else 80)
    try:
        literal = [str(ipaddress.ip_address(host))]
    except ValueError:
        literal = None
    addrs = literal or resolve(host, port)
    if not addrs:
        raise OutboundBlocked("unresolvable")
    for a in addrs:  # ALL answers must be allowed: a mixed public/private answer is a rebinding setup
        reason = classify(a, host, s)
        if reason:
            raise OutboundBlocked(reason)
    public = classify_public_only(addrs[0])
    if u.scheme == "http" and s.env == "prod" and public:
        raise OutboundBlocked("https_required")
    return Target(u.scheme, host, port, addrs[0])


def classify_public_only(ip_text: str) -> bool:
    ip = _normalize(ipaddress.ip_address(ip_text))
    return not any(ip in n for n in _NEVER_PUBLIC) and ip.is_global


class GuardedTransport(httpx.BaseTransport):
    """Validates, then connects to the validated address (Host/SNI preserved). Re-validates on EVERY request, so redirects are covered.

    Connections are NOT shared between host names. The request goes to the pinned IP, and httpcore keys its keep-alive pool by (scheme, address, port): without more, two names that resolve to the
    same address (every host behind an SNI-routing egress gateway does) would share one TLS connection, and the second request would travel, with its own Host header, on a session that was opened
    (and whose certificate was verified) for the FIRST name. So an https request uses a pool of its own per name; connections are still reused for the same name. A transport passed in by the caller
    is used as it is (it is the caller's pool)."""

    MAX_POOLS = 64

    def __init__(self, inner: httpx.BaseTransport | None = None, settings: Settings | None = None, *, verify: ssl.SSLContext | bool = True):
        self._supplied = inner is not None
        self._verify = verify
        self.inner = inner or httpx.HTTPTransport(retries=0, verify=verify)  # plain http, and https when the caller supplied its own transport
        self.settings = settings
        self._pools: OrderedDict[str, httpx.BaseTransport] = OrderedDict()
        self._lock = threading.Lock()

    def _inner_for(self, target: Target) -> httpx.BaseTransport:
        if self._supplied or target.scheme != "https":
            return self.inner
        key = target.host.lower()
        with self._lock:
            pool = self._pools.get(key)
            if pool is None:
                pool = httpx.HTTPTransport(retries=0, verify=self._verify)
                self._pools[key] = pool
                while len(self._pools) > self.MAX_POOLS:
                    _old, evicted = self._pools.popitem(last=False)
                    evicted.close()
            else:
                self._pools.move_to_end(key)
            return pool

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        target = check_url(str(request.url), self.settings)
        host_header = request.headers.get("host") or request.url.netloc.decode()
        pinned = request.url.copy_with(host=target.ip)
        extensions = {**request.extensions, "sni_hostname": target.host} if target.scheme == "https" else dict(request.extensions)
        headers = httpx.Headers(request.headers)
        headers["host"] = host_header
        new = httpx.Request(request.method, pinned, headers=headers, content=request.content, extensions=extensions)
        return self._inner_for(target).handle_request(new)

    def close(self) -> None:
        self.inner.close()
        with self._lock:
            pools, self._pools = list(self._pools.values()), OrderedDict()
        for pool in pools:
            pool.close()


def guarded_client(*, timeout: float = 10.0, settings: Settings | None = None, transport: httpx.BaseTransport | None = None,
                   headers: dict[str, str] | None = None, verify: ssl.SSLContext | bool = True) -> httpx.Client:
    """An httpx client that cannot be pointed at an internal address. Redirects are NOT followed (a 3xx is returned to the caller, which
    must re-check its Location with :func:`check_url` before using it)."""
    return httpx.Client(transport=GuardedTransport(transport, settings, verify=verify), timeout=timeout, follow_redirects=False, headers=headers)


def check_host(host: str, port: int, *, plain: bool = False, settings: Settings | None = None) -> Target:
    """The same policy for a raw TCP destination (SMTP, syslog, S3 endpoints that are not URLs). ``plain`` = no transport encryption: refused for public
    hosts in prod (``tls_required``). Returns the validated address to connect to (callers pin it)."""
    s = settings or get_settings()
    try:
        try:
            literal = [str(ipaddress.ip_address(host))]
        except ValueError:
            literal = None
        if not host or len(host) > 253:
            raise OutboundBlocked("no_host")
        addrs = literal or resolve(host, port)
        if not addrs:
            raise OutboundBlocked("unresolvable")
        for a in addrs:
            reason = classify(a, host, s)
            if reason:
                raise OutboundBlocked(reason)
        if plain and s.env == "prod" and classify_public_only(addrs[0]):
            raise OutboundBlocked("tls_required")
        return Target("tcp", host, port, addrs[0])
    except OutboundBlocked as e:
        from triagepilot_api.core import metrics

        metrics.OUTBOUND_BLOCKED.labels(e.reason).inc()
        raise
