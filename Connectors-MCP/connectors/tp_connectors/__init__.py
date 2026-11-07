"""Connector registry (manifests, diagnostics), the pull connectors, ticketing, and the Wazuh active-response connector."""

from .manifests import CONNECTOR_MANIFESTS, ConnectorManifest, run_connection_test
from .targets import ConnectorUnavailable, TargetError, validate_target
from .ticketing import MANIFESTS as _TICKETING_MANIFESTS
from .wazuh_response import ResponseError, WazuhActiveResponse

CONNECTOR_MANIFESTS.update(_TICKETING_MANIFESTS)  # ticketing connectors (jira, servicenow): see ticketing.py

__all__ = [
    "CONNECTOR_MANIFESTS",
    "ConnectorManifest",
    "ConnectorUnavailable",
    "ResponseError",
    "TargetError",
    "WazuhActiveResponse",
    "run_connection_test",
    "validate_target",
]
