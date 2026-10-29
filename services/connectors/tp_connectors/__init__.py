"""Connector registry (manifests, diagnostics) and the simulated mock_edr response connector."""

from .manifests import CONNECTOR_MANIFESTS, ConnectorManifest, run_connection_test
from .mock_edr import ConnectorUnavailable, MockEDR, TargetError, validate_target
from .ticketing import MANIFESTS as _TICKETING_MANIFESTS

CONNECTOR_MANIFESTS.update(_TICKETING_MANIFESTS)  # ticketing connectors (jira, servicenow): see ticketing.py

__all__ = [
    "CONNECTOR_MANIFESTS",
    "ConnectorManifest",
    "ConnectorUnavailable",
    "MockEDR",
    "TargetError",
    "run_connection_test",
    "validate_target",
]
