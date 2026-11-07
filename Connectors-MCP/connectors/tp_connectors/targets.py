"""Response-action targets: what a single action may touch, validated before any connector is called (isolate host, disable account, block IP)."""

from __future__ import annotations

import ipaddress
import re

_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,127}$")
SUPPORTED = ("isolate_host", "disable_account", "block_ip")


class TargetError(ValueError):
    pass


class ConnectorUnavailable(Exception):
    pass


def validate_target(action_type: str, target: str) -> str:
    """Return a normalized target or raise TargetError. Scope is deliberately narrow (single object)."""
    target = target.strip()
    if action_type == "block_ip":
        try:
            ip = ipaddress.ip_address(target)
        except ValueError as exc:
            raise TargetError("block_ip target must be a single IP address (ranges are not allowed)") from exc
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            raise TargetError("target IP is not blockable")
        return str(ip)
    if action_type == "isolate_host":
        if not _HOST.match(target):
            raise TargetError("isolate_host target must be a single hostname")
        return target
    if action_type == "disable_account":
        if not _USER.match(target):
            raise TargetError("disable_account target must be a single account name")
        return target
    if action_type in {"reset_credentials", "create_ticket"}:
        if not target or len(target) > 256:
            raise TargetError("target is required")
        return target
    raise TargetError("unsupported action type")
