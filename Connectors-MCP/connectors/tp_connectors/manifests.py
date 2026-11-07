"""Connector manifests (spec 10.2) and sanitized connection tests (FR-002)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ConnectorManifest:
    type: str
    version: str
    title: str = ""
    category: str = "siem"  # siem | response | intel | custom
    description: str = ""
    supported_actions: tuple[str, ...] = ()
    required_scopes: tuple[str, ...] = ()
    egress_destinations: tuple[str, ...] = ()  # who this connector talks to (the customer-supplied host is added by the API when configured)
    required_config: tuple[str, ...] = ()
    data_classification: str = "internal"
    known_limitations: tuple[str, ...] = field(default_factory=tuple)
    capabilities: tuple[str, ...] = ()  # push | poll | backfill | actions | callback
    fields_collected: tuple[str, ...] = ()  # what is read from the source (spec 10.2)
    supported_versions: tuple[str, ...] = ()
    rate_limit: str = ""
    retry_policy: str = ""
    licensing_note: str = ""
    secret_label: str = ""  # what the write-only secret holds ("" = none)
    secret_format: str = ""
    config_fields: tuple[dict, ...] = ()  # drives the setup wizard: {name, label, type, required, default?, options?, help?}


_POLL_FIELDS = (
    {"name": "poll_enabled", "label": "Poll this source", "type": "boolean", "required": False, "default": True,
     "help": "Turn off to keep the connector for pushed events only."},
    {"name": "poll_interval_s", "label": "Poll interval (seconds)", "type": "integer", "required": False, "default": 60, "min": 15, "max": 3600},
    {"name": "lookback_s", "label": "First-run look-back (seconds)", "type": "integer", "required": False, "default": 3600, "min": 60, "max": 2_592_000,
     "help": "How far back the very first poll reads. Use backfill for older data."},
    {"name": "page_size", "label": "Page size", "type": "integer", "required": False, "default": 200, "min": 1, "max": 1000},
    {"name": "max_pages", "label": "Pages per poll", "type": "integer", "required": False, "default": 10, "min": 1, "max": 200},
)
_POLL_RETRY = "Exponential backoff 30 s, 60 s, 120 s ... capped at 15 min; 429 honours Retry-After; a rejected credential stops polling until it is changed."
_ACTIONS = ("isolate_host", "disable_account", "block_ip")

CONNECTOR_MANIFESTS: dict[str, ConnectorManifest] = {
    "wazuh": ConnectorManifest(
        "wazuh", "1.1", title="Wazuh", category="siem",
        description="Reads alerts from the Wazuh indexer (OpenSearch). The Wazuh manager API does not serve alerts, so the connector queries the wazuh-alerts index.",
        required_scopes=("read on the wazuh-alerts-* index",), egress_destinations=("customer Wazuh indexer",),
        required_config=("base_url",), capabilities=("poll", "backfill", "push"),
        fields_collected=("rule id/level/description/groups/mitre", "agent id/name/ip", "data.* (source IPs, users, process, file)", "full_log (clipped)", "timestamps"),
        supported_versions=("Wazuh 4.3 - 4.14 (indexer / OpenSearch 2.x)",),
        rate_limit="One query per page; at most page_size x max_pages documents per poll (defaults 200 x 10 per 60 s). 429 is honoured.",
        retry_policy=_POLL_RETRY,
        licensing_note="Wazuh is GPLv2/Apache-2.0 open source; reading your own indexer needs no licence. No Wazuh code is redistributed.",
        secret_label="Indexer credentials", secret_format="user:password (a read-only role on wazuh-alerts-*)",
        known_limitations=("Alerts are read-only; no response actions", "Self-signed lab certificates need verify_tls=false (refused in prod)"),
        config_fields=(
            {"name": "base_url", "label": "Wazuh indexer URL", "type": "url", "required": True, "help": "e.g. https://wazuh-indexer.corp.internal:9200"},
            {"name": "index", "label": "Alert index pattern", "type": "string", "required": False, "default": "wazuh-alerts-*"},
            {"name": "auth", "label": "Authentication", "type": "enum", "required": False, "default": "basic", "options": ["basic", "bearer", "api_key"]},
            {"name": "verify_tls", "label": "Verify TLS certificate", "type": "boolean", "required": False, "default": True},
            {"name": "ca_pem", "label": "Indexer CA certificate (PEM, public certificate only)", "type": "pem", "required": False,
             "help": "Needed when the Wazuh indexer uses a private or self-signed certificate. Paste the indexer's certificate or its CA (BEGIN CERTIFICATE blocks only, up to 5, "
                     "never a private key). The certificate must carry a subject alternative name (SAN) for the host name in base_url, because host name verification stays on. "
                     "It is validated when saved and shown back only as a fingerprint and expiry date."},
            *_POLL_FIELDS,
        ),
    ),
    "elastic": ConnectorManifest(
        "elastic", "1.1", title="Elastic Security", category="siem",
        description="Polls Elastic Security detection alerts through Kibana's detection-engine search (or the alerts index directly).",
        required_scopes=("Kibana: Security > Read (detection alerts); or read + view_index_metadata on .alerts-security.alerts-*",),
        egress_destinations=("customer Kibana / Elasticsearch",), required_config=("base_url",), capabilities=("poll", "backfill", "push"),
        fields_collected=("kibana.alert.* (rule, severity, risk score, status, reason)", "host.*, user.*, source.*, destination.*, process.*, file.*", "event.*", "timestamps"),
        supported_versions=("Elastic Stack 8.x (Kibana detection engine API, .alerts-security.alerts-*)",),
        rate_limit="One query per page; at most page_size x max_pages documents per poll. 429 is honoured.",
        retry_policy=_POLL_RETRY,
        licensing_note="Reading your own deployment's alerts needs no extra licence; detection alerts require an Elastic Security-capable licence on the customer's side.",
        secret_label="API key (or user:password)", secret_format="the base64 'encoded' API key from Kibana (auth=api_key), or user:password (auth=basic)",
        known_limitations=("Alerts are read-only; no response actions",),
        config_fields=(
            {"name": "base_url", "label": "Kibana (or Elasticsearch) URL", "type": "url", "required": True, "help": "e.g. https://kibana.corp.internal:5601"},
            {"name": "api", "label": "Read through", "type": "enum", "required": False, "default": "kibana", "options": ["kibana", "elasticsearch"]},
            {"name": "space", "label": "Kibana space", "type": "string", "required": False, "default": "default"},
            {"name": "index", "label": "Alerts index (elasticsearch mode)", "type": "string", "required": False, "default": ".alerts-security.alerts-*"},
            {"name": "auth", "label": "Authentication", "type": "enum", "required": False, "default": "api_key", "options": ["api_key", "basic", "bearer"]},
            {"name": "verify_tls", "label": "Verify TLS certificate", "type": "boolean", "required": False, "default": True},
            *_POLL_FIELDS,
        ),
    ),
    "webhook": ConnectorManifest(
        "webhook", "1.0", title="Webhook (push)", category="custom",
        description="Your tools POST events to /v1/ingest/events with a token; nothing is polled. Store a signing secret and every push (of the sources you list, default all) must also be signed.",
        capabilities=("push",), fields_collected=("whatever you send",),
        secret_label="Signing secret (optional)", secret_format="a long random string shared with the sender; when set, each push needs X-TP-Timestamp and X-TP-Signature: sha256=HMAC-SHA256(secret, '<timestamp>.<body>')",
        known_limitations=("without a signing secret the connector is token-only",),
        config_fields=(
            {"name": "sources", "label": "Sources covered by the signature", "type": "string", "required": False, "help": "Comma separated ingest sources (wazuh, elastic, proxy, ...). Empty = every pushed source."},
        ),
    ),
    "wazuh_response": ConnectorManifest(
        "wazuh_response", "1.0", title="Wazuh active response", category="response",
        description="Runs approved actions as Wazuh active response through the manager's API: firewall-drop for block_ip, disable-account for disable_account, "
                    "isolate-host (TriagePilot's script; Wazuh ships none) for isolate_host. An action is reported executed only after the manager's own "
                    "active-response alert confirms the agent ran it.",
        supported_actions=_ACTIONS, capabilities=("actions",),
        required_scopes=("Wazuh API user allowed to run active response (role: active-response)",
                         "optional: agent:read on the target agents, so their Active state is verified before a command is sent"),
        egress_destinations=("your Wazuh manager API", "your Wazuh indexer"),
        required_config=("manager_url", "indexer_url"), fields_collected=("action type, target, approval record, idempotency key (no evidence content)",),
        supported_versions=("Wazuh 4.12",), secret_label="Wazuh API password",
        secret_format="the password of the Wazuh API user (stored by reference only)",
        rate_limit="One API call per approved action.",
        retry_policy="The command is queued once per execute call; the Wazuh API does not de-duplicate, so a repeat call for the same idempotency key must be prevented by the caller.",
        known_limitations=("block_ip and disable_account run on the configured agent_ids only", "isolate_host needs the isolate-host script installed on the agent",
                           "isolate_host finds its agent in host_agent_ids (agent name = id), so no agent listing is needed; a host missing from it is looked up by name, which needs agent:read",
                           "without agent:read the agent's Active state is unverified: the command is still sent and the warning says so",
                           "isolate_host can be undone (the script is sent the argument delete); block_ip and disable_account end with the manager's own active-response timeout",
                           "the manager API confirms queueing, not execution: confirmation comes from the agent's active-response alert"),
        config_fields=(
            {"name": "manager_url", "label": "Wazuh manager API URL", "type": "url", "required": True, "help": "https://<manager>:55000"},
            {"name": "indexer_url", "label": "Wazuh indexer URL (to confirm the effect)", "type": "url", "required": True, "help": "http(s)://<indexer>:9200"},
            {"name": "ca_pem", "label": "CA certificate for the manager and the indexer (PEM, public certificates only)", "type": "pem", "required": False,
             "help": "Needed when the Wazuh manager or indexer uses a private or self-signed certificate. One bundle secures both connections: paste the manager's and the indexer's "
                     "certificates (or their CA) together (BEGIN CERTIFICATE blocks only, up to 5, never a private key). Each certificate must carry a subject alternative name (SAN) "
                     "for the host name in manager_url and indexer_url respectively, because host name verification stays on. "
                     "It is validated when saved and shown back only as a fingerprint and expiry date."},
            {"name": "username", "label": "Wazuh API user", "type": "string", "required": True, "help": "the API user whose password is the secret"},
            {"name": "indexer_username", "label": "Wazuh indexer user (to confirm the effect)", "type": "string", "required": False,
             "help": "the indexer user whose password is the connector's second secret (indexer_secret)"},
            {"name": "agent_ids", "label": "Agent ids that enforce block_ip / disable_account", "type": "string", "required": False,
             "help": "comma separated Wazuh agent ids, e.g. 001,002; leave empty if the connector only isolates hosts"},
            {"name": "host_agent_ids", "label": "Agent of each host that may be isolated", "type": "string", "required": False,
             "help": "comma separated name=id pairs, e.g. web-01=003,db-02=005; the name is the host the action targets"},
        ),
    ),
    "webhook_action": ConnectorManifest(
        "webhook_action", "1.0", title="Response bridge (signed webhook)", category="response",
        description="Sends approved actions, signed, to your SOAR/EDR bridge and waits for the bridge's signed callback. "
                    "An action is only ever reported as executed after that callback.",
        supported_actions=_ACTIONS, capabilities=("actions", "callback"),
        required_scopes=("the bridge decides: scope it to the three actions it should accept",), egress_destinations=("customer response bridge",),
        required_config=("url",), fields_collected=("action type, target, case id, approval record, idempotency key (no evidence content)",),
        supported_versions=("TriagePilot bridge protocol v1 (docs/contracts/api.md)",),
        rate_limit="One request per approved action; replays use the same idempotency key.",
        retry_policy="Delivery is attempted once per execute call; a bridge that did not accept the request leaves the action approved so it can be "
                     "retried. An accepted request that is never confirmed fails after callback_ttl_s.",
        licensing_note="Your bridge, your licences.", secret_label="Signing secret",
        secret_format="a long random string shared with the bridge (HMAC-SHA256)",
        known_limitations=("The bridge must POST the signed callback; there is no polling fallback",),
        config_fields=(
            {"name": "url", "label": "Bridge URL", "type": "url", "required": True, "help": "https endpoint that accepts the signed action request"},
            {"name": "supported_actions", "label": "Actions this bridge accepts", "type": "multi", "required": False, "default": list(_ACTIONS), "options": list(_ACTIONS)},
            {"name": "callback_ttl_s", "label": "Callback deadline (seconds)", "type": "integer", "required": False, "default": 900, "min": 30, "max": 86400},
            {"name": "timeout_s", "label": "Request timeout (seconds)", "type": "integer", "required": False, "default": 10, "min": 1, "max": 60},
        ),
    ),
    "threat_intel": ConnectorManifest(
        "threat_intel", "1.0", title="Threat intelligence", category="intel", egress_destinations=("local copy of the CISA KEV catalog and MITRE ATT&CK",),
        known_limitations=("answers from the fetched CISA KEV catalog and ATT&CK release only; no IP/domain/hash reputation feed is configured",),
    ),
}


def run_connection_test(connector_type: str, config: dict, has_secret: bool) -> tuple[bool, list[str]]:
    """Static validation with sanitized, actionable diagnostics. Never echoes config values. (Wazuh/Elastic get a LIVE test from the API.)"""
    manifest = CONNECTOR_MANIFESTS.get(connector_type)
    if manifest is None:
        return False, ["Unknown connector type."]
    diag: list[str] = []
    ok = True
    for key in manifest.required_config:
        if not config.get(key):
            ok = False
            diag.append(f"Missing required setting '{key}'.")
    if connector_type in {"wazuh", "elastic", "webhook_action", "wazuh_response", "jira", "servicenow"} and not has_secret:
        ok = False
        diag.append("No credential configured. Provide a secret (it is stored by reference only).")
    if ok:
        diag.append("Configuration is valid.")
    return ok, diag
