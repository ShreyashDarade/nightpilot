"""Connector manifests (spec 10.2) and sanitized connection tests (FR-002)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ConnectorManifest:
    type: str
    version: str
    supported_actions: tuple[str, ...] = ()
    required_scopes: tuple[str, ...] = ()
    egress_destinations: tuple[str, ...] = ()
    required_config: tuple[str, ...] = ()
    data_classification: str = "internal"
    known_limitations: tuple[str, ...] = field(default_factory=tuple)


CONNECTOR_MANIFESTS: dict[str, ConnectorManifest] = {
    "wazuh": ConnectorManifest(
        "wazuh", "1.0", required_scopes=("alerts:read",), egress_destinations=("customer-wazuh-api",),
        required_config=("base_url",), known_limitations=("Phase 1: push ingestion only; polling not implemented",),
    ),
    "elastic": ConnectorManifest(
        "elastic", "1.0", required_scopes=("alerts:read",), egress_destinations=("customer-elastic",),
        required_config=("base_url",), known_limitations=("Phase 1: push ingestion only; polling not implemented",),
    ),
    "webhook": ConnectorManifest("webhook", "1.0", known_limitations=("signature validation deferred",)),
    "mock_edr": ConnectorManifest(
        "mock_edr", "1.0", supported_actions=("isolate_host", "disable_account", "block_ip"),
        required_scopes=("response:execute",), known_limitations=("simulated: no real infrastructure is touched",),
    ),
    "threat_intel": ConnectorManifest(
        "threat_intel", "1.0", egress_destinations=("offline-bundle",),
        known_limitations=("offline sample IOC bundle only in Phase 1",),
    ),
}


def run_connection_test(connector_type: str, config: dict, has_secret: bool) -> tuple[bool, list[str]]:
    """Static validation with sanitized, actionable diagnostics. Never echoes config values."""
    manifest = CONNECTOR_MANIFESTS.get(connector_type)
    if manifest is None:
        return False, ["Unknown connector type."]
    diag: list[str] = []
    ok = True
    for key in manifest.required_config:
        if not config.get(key):
            ok = False
            diag.append(f"Missing required setting '{key}'.")
    if connector_type in {"wazuh", "elastic"} and not has_secret:
        ok = False
        diag.append("No credential configured. Provide a secret (it is stored by reference only).")
    if ok:
        diag.append("Configuration is valid.")
        if connector_type in {"wazuh", "elastic"}:
            diag.append("Live connectivity checks are not performed in this environment (Phase 1).")
        if connector_type == "mock_edr":
            diag.append("Simulated connector ready; actions are not executed against real systems.")
    return ok, diag
