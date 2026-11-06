"""Simulated EDR connector: isolate host, disable account, block IP. Idempotent by key."""

from __future__ import annotations

import ipaddress
import re
import threading
from datetime import UTC, datetime
from typing import Any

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


class MockEDR:
    """In-memory ledger keyed by idempotency key: repeating a key never repeats the effect."""

    name = "mock_edr"

    def __init__(self) -> None:
        self._ledger: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.available = True

    def supports(self, action_type: str) -> bool:
        return action_type in SUPPORTED

    def dry_run(self, action_type: str, target: str) -> dict[str, Any]:
        target = validate_target(action_type, target)
        effects = {
            "isolate_host": f"Host {target} would be network-isolated; only the EDR management channel stays reachable.",
            "disable_account": f"Account {target} would be disabled and active sessions revoked.",
            "block_ip": f"Egress and ingress traffic to/from {target} would be blocked at the perimeter.",
        }
        warnings = []
        if action_type == "isolate_host":
            warnings.append("Isolation interrupts user work and running jobs on the host.")
        if action_type == "block_ip":
            try:
                if ipaddress.ip_address(target).is_private:
                    warnings.append("Target is a private (internal) address; confirm it is not shared infrastructure.")
            except ValueError:
                pass
        return {
            "expected_effect": effects.get(action_type, "Simulated no-op."),
            "target_scope": {"kind": action_type, "target": target, "count": 1},
            "warnings": warnings,
        }

    def execute(self, action_type: str, target: str, idempotency_key: str) -> dict[str, Any]:
        if not self.available:
            raise ConnectorUnavailable("mock_edr is unavailable")
        if not self.supports(action_type):
            raise TargetError("action type not supported by this connector")
        target = validate_target(action_type, target)
        with self._lock:
            if idempotency_key in self._ledger:
                return {**self._ledger[idempotency_key], "replayed": True}
            result = {
                "simulated": True,
                "connector": self.name,
                "action_type": action_type,
                "target": target,
                "status": "succeeded",
                "detail": self.dry_run(action_type, target)["expected_effect"],
                "completed_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "replayed": False,
            }
            self._ledger[idempotency_key] = result
            return dict(result)
