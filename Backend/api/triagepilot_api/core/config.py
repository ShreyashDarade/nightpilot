"""Runtime settings. Everything comes from the environment (``TP_*``); no secrets live in code."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[4]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TP_", env_file=str(REPO_ROOT / ".env"), extra="ignore")

    env: str = "dev"  # dev | test | prod
    database_url: str = f"sqlite:///{(REPO_ROOT / 'data' / 'triagepilot.db').as_posix()}"
    redis_url: str | None = None
    blob_dir: str = str(REPO_ROOT / "data" / "blobs")
    # ---- optional backends (Phase 4 item 11). The defaults are the laptop ones; naming a URL alone never switches anything on (the prod compose sets URLs for
    # services that may not run), the selector does. Secrets come as TP_<NAME>_FILE (mounted secret) like every other setting.
    search_backend: str = "sql"  # TP_SEARCH_BACKEND: sql (the database is the index) | elasticsearch (alerts/events full-text mirrored to Elasticsearch/OpenSearch)
    elastic_url: str | None = None  # TP_ELASTIC_URL: https://elasticsearch:9200
    elastic_username: str | None = None
    elastic_password: str | None = None
    elastic_api_key: str | None = None  # alternative to username/password ("id:key" base64 form accepted by Elasticsearch)
    elastic_ca_file: str | None = None  # PEM bundle to trust for https (self-managed clusters)
    search_index_prefix: str = "triagepilot"  # indices are <prefix>-alerts and <prefix>-events
    search_timeout_s: float = 3.0  # a search that takes longer falls back to the database for that request
    ingest_mode: str = "auto"  # TP_INGEST_MODE: sync | async | auto (async in prod when the queue is kafka/redis, sync otherwise). async = POST /ingest/events returns 202 after storing + enqueueing
    intake_consumers: int = 1  # consumer threads per API process (0 = none here: run `python -m triagepilot_api.intake.worker` elsewhere); only used in async mode
    intake_batch: int = 500  # messages a consumer takes per pass (per-batch work is amortised over them)
    intake_batch_wait_ms: int = 400  # how long a consumer waits for stragglers to fill a batch (adds at most this much to the end-to-end lag)
    intake_max_attempts: int = 5  # an event that fails this many times is dead-lettered
    intake_max_backlog: int = 200_000  # queue depth beyond which ingest answers 503 + Retry-After instead of accepting more
    intake_sweep_age_s: int = 900  # accepted rows still "queued" after this long are candidates for re-publishing (publish failed / queue lost them)
    intake_sweep_idle_depth: int = 1000  # ...but only while the queue is nearly empty: a deep queue means the rows are simply waiting their turn, not lost
    intake_sweep_per_cycle: int = 2000  # at most this many rows are re-published per sweep (all tenants together)
    intake_sweep_cooldown_s: int = 900  # a row this process re-published is left alone for this long (the queue is given time to deliver it)
    intake_lock_wait_s: int = 30  # a consumer waits at most this long for its tenant's write turn (then the WHOLE batch is retried after a backoff)
    intake_retry_attempts: int = 6  # whole-batch retries on a transient database error (lock wait, deadlock, connection) before the batch is handed back to the queue
    intake_write_chunk: int = 100  # most events one write transaction (one tenant turn, one set of alert row locks) covers; a larger batch is committed in chunks of this size
    intake_write_chunk_min: int = 50  # the adaptive chunk never shrinks below this (a smaller chunk only multiplies the fixed per-chunk work: CPU per event x20 in gate r7)
    intake_write_target_s: float = 3.0  # a write turn held longer than this shrinks the next chunk by a quarter (a quicker one grows it back): API writers wait at most about this long, under their 5 s lock timeout
    correlation_fanout_cap: int = 100  # TP_CORRELATION_FANOUT_CAP: an entity (user / IP / host) held by more alerts than this inside its rule window is a hub and no longer links routine alerts
    correlation_hub_sources: int = 50  # a technique-bearing alert still sees this many of a hub's most recent technique-bearing holders
    correlation_size_cap: int = 50  # TP_CORRELATION_SIZE_CAP: a link that would grow a component past this is refused when the alert being added is routine (no technique, priority <= medium); alerts with a technique or priority high+ are bounded only by the hard cap. 50 (not 200) because a routine component's incident is recomputed whole: b3's pinned comparison on 8d7eba6 showed cap 50 beats 200 on wall and drain time through the link-forming stretch and ties at the ends
    correlation_size_hard_cap: int = 1000  # ...and past this for every alert (bounded work per chunk)
    # The facts cache holds parsed entity / technique sets: about 7 KB for an entity-rich fp2 alert (about 70 set members), so 20 000 alerts is about 140 MB per process (the intake
    # container's limit is 1 GB). It is bounded twice, whichever bites first: this many alerts, and this many set members in total (400 000 members is about 20 000 such alerts).
    correlation_facts_cache_size: int = 20000  # TP_CORRELATION_FACTS_CACHE_SIZE: alerts whose correlation facts a process keeps parsed (0 = off; the version is checked in the database on every use)
    correlation_facts_cache_elements: int = 400000  # TP_CORRELATION_FACTS_CACHE_ELEMENTS: total set members (plus one per alert) the facts cache may hold
    correlation_refused_cache_size: int = 200000  # TP_CORRELATION_REFUSED_CACHE_SIZE: size-refused (alert, alert) pairs a process remembers so the next chunk skips their rule evaluation (0 = off)
    incident_refresh: str = "deferred"  # TP_INCIDENT_REFRESH inline|deferred: the async consumer recomputes incidents inside the ingest turn (inline) or marks the touched alerts and drains them later (deferred). The synchronous API path is always inline.
    incident_debounce_s: float = 2.0  # TP_INCIDENT_DEBOUNCE_S: a dirty mark is due this long after its EARLIEST unrefreshed touch, counting the time until the consumer can next look (the EWMA of a chunk plus a drain): due when age + that >= this. Any due mark makes the drain take every dirty mark of the tenant
    incident_debounce_routine_s: float = 4.0  # ...and this long for a seed that is routine (no technique, priority <= medium)
    incident_lag_cap_s: float = 8.0  # TP_INCIDENT_LAG_CAP_S: no mark waits longer (from its earliest touch): past it the consumer drains BEFORE taking the next chunk (backpressure). Keep under the 10 s paging-lag SLO with the drain turn's own length
    incident_drain_budget_s: float = 1.0  # TP_INCIDENT_DRAIN_BUDGET_S: a drain turn aims to hold the tenant's write turn no longer than this (its seed count adapts); due seeds that remain are drained by the next turn at once
    incident_drain_max_seeds: int = 2000  # TP_INCIDENT_DRAIN_MAX_SEEDS: dirty marks one drain turn takes at most
    incident_immediate_priorities: str = "high,critical"  # TP_INCIDENT_IMMEDIATE_PRIORITIES: a touched alert at one of these priorities is refreshed inline in the ingest turn, as before (fastest paging)
    incident_hits_per_tenant: int = 20000  # TP_INCIDENT_HITS_PER_TENANT: stage hits (a few dozen bytes each) the deferred refresh buffers per tenant between a turn and its drain (0 = off: a drain then reloads the events of changed alerts)
    incident_hits_per_process: int = 100000  # TP_INCIDENT_HITS_PER_PROCESS: the same, over every tenant of the process
    incident_quarantine_attempts: int = 5  # TP_INCIDENT_QUARANTINE_ATTEMPTS: refresh failures of one seed before it is set aside
    incident_quarantine_cooldown_s: float = 600.0  # TP_INCIDENT_QUARANTINE_COOLDOWN_S: a quarantined seed is put back in the queue after this long
    profile_hz: float = 0.0  # TP_PROFILE_HZ: in-process sampling profiler (stdlib; see profiler.py); 0 = off, max 200. Writes collapsed stacks to files, never serves them
    profile_dir: str = "/tmp/tp-profile"  # TP_PROFILE_DIR: where the profiler writes (mode 0600 files)
    profile_dump_s: float = 30.0  # TP_PROFILE_DUMP_S: how often the cumulative file is rewritten (0 = only on SIGUSR1 / exit)
    audit_chain_mode: str = "deferred"  # TP_AUDIT_CHAIN_MODE: deferred = a request only INSERTS its audit events (no lock) and the leader chainer links them within audit_chain_interval_s; inline = chained inside the request's own transaction (tests, single-process dev)
    audit_chain_interval_s: float = 1.0  # TP_AUDIT_CHAIN_INTERVAL_S: how often the chainer leader looks for unchained events (the chain lag is about this)
    audit_chain_batch: int = 2000  # TP_AUDIT_CHAIN_BATCH: events one chainer transaction links per tenant
    audit_chain_stall_s: float = 120.0  # TP_AUDIT_CHAIN_STALL_S: a tenant whose oldest unchained event is older than this fails verification (chainer_stalled): a verification never reports ok over a tail nobody is chaining
    intake_metrics_port: int = 9102  # the stand-alone intake worker serves /metrics here (0 = off); same access rule as the API's /metrics (TP_METRICS_TOKEN or a private peer)
    intake_metrics_host: str = "0.0.0.0"  # noqa: S104 - a worker pod/container listens on its network interface so Prometheus can scrape it; the endpoint is token/peer guarded
    intake_poll_budget_s: int = 120  # poll-to-commit: one consumer pass (waits, retries, writes) never runs longer than this, well under kafka_max_poll_interval_ms
    export_runner: str = "auto"  # TP_EXPORT_RUNNER: process (a child process builds the package: the API process never pays the CPU) | inline | auto (process, except in tests)
    queue_backend: str = "auto"  # TP_QUEUE_BACKEND: auto (redis if TP_REDIS_URL answers, else in-process) | memory | redis | kafka (Redpanda / Apache Kafka)
    kafka_bootstrap: str | None = None  # TP_KAFKA_BOOTSTRAP: redpanda:9092[,broker2:9092]
    kafka_topic: str = "triagepilot.intake"
    kafka_group: str = "triagepilot-intake"
    kafka_partitions: int = 12  # an existing topic with fewer is extended at boot; tenants are pinned to partitions (tenant_partitions), so scale out = more partitions + more consumers
    kafka_depth_refresh_s: float = 1.5  # the queue-depth probe's interval; the request path and /metrics read its cached value
    kafka_max_poll_interval_ms: int = 300_000  # a consumer that does not poll again within this is evicted from the group (rebalance); intake_poll_budget_s keeps a pass far below it
    kafka_session_timeout_ms: int = 30_000
    kafka_security_protocol: str = "PLAINTEXT"  # PLAINTEXT | SSL | SASL_PLAINTEXT | SASL_SSL
    kafka_sasl_mechanism: str | None = None  # PLAIN | SCRAM-SHA-256 | SCRAM-SHA-512
    kafka_sasl_username: str | None = None
    kafka_sasl_password: str | None = None
    kafka_ca_file: str | None = None
    # Dev JWT signing key. If unset a random per-process key is generated (tokens die on restart);
    # scripts/dev writes a persistent random key into the git-ignored .env.
    jwt_secret: str | None = None
    jwt_ttl_s: int = 8 * 3600
    # Signs per-run worker tokens. Distinct from jwt_secret so user tokens never work as run tokens.
    run_token_secret: str | None = None
    # Master key for per-tenant encryption of provider API keys (BYOK). Required in prod; dev generates a per-process one.
    secrets_key: str | None = None
    secrets_key_previous: str | None = None  # comma separated old master keys, kept only until `rotate-secrets-key` has re-encrypted everything
    secrets_provider: str = "env"  # env | file | kms (see secrets_box.py)
    secrets_key_file: str | None = None  # TP_SECRETS_PROVIDER=file: path of a mounted secret (first line = current key)
    kms_adapter: str | None = None  # TP_SECRETS_PROVIDER=kms: "package.module:Class" implementing secrets_box.Kms
    ollama_url: str | None = None  # local model endpoint (no key, no hosted egress); unset = Ollama unavailable
    rule_noisy_threshold: float = 0.20  # TP_RULE_NOISY_THRESHOLD: a production rule that matches more than this share of the events it is tried on (24 h, at least 200 events) is FLAGGED noisy; never disabled
    embed_model: str = "nomic-embed-text"  # TP_EMBED_MODEL: the Ollama embedding model the knowledge search embeds documents and queries with
    worker_url: str | None = None  # http://investigation-worker:9000 when workers run as a container
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    run_deadline_s: int = 90
    run_executor: str = "pool"  # "pool" = bounded background workers; "sync" = inline (tests only)
    max_concurrent_runs: int = 8  # investigation runs executing at once per API process; the rest wait as status "queued"
    max_active_runs_per_tenant: int = 100  # queued + running per tenant; beyond this a kickoff is refused with 429
    run_drain_s: int = 20  # shutdown: how long running investigations may finish before the process exits
    inline_workers: bool = True  # run the intake consumer and investigation worker in-process
    login_rate_limit_per_min: int = 20
    # ---- security (see net_guard.py, ratelimit.py, security.py)
    outbound_allow: str | None = None  # TP_OUTBOUND_ALLOW: comma list of hostnames/CIDRs that outbound calls may reach even if private
    outbound_allow_private: bool | None = None  # default: allowed in dev/test, denied in prod
    trusted_proxies: str | None = None  # TP_TRUSTED_PROXIES: CIDRs whose X-Forwarded-For/-Proto are believed (e.g. the Caddy container)
    rate_limits: str | None = None  # TP_RATE_LIMITS: JSON overrides {"ingest": {"tenant": [1200, 60]}}
    rate_limits_enabled: bool | None = None  # default: on everywhere except env=test (set it to test the limiter)
    max_body_bytes: int = 1 * 1024 * 1024  # request body limit (streamed, so chunked bodies cannot dodge it)
    max_ingest_body_bytes: int = 10 * 1024 * 1024  # ingest and bulk-import endpoints
    scan_max_mb: int = 200  # TP_SCAN_MAX_MB: the largest repository archive a scan downloads (the job stops and fails the scan beyond it)
    scan_archive_max_mb: int = 32  # TP_SCAN_ARCHIVE_MAX_MB: the largest uploaded archive (the request is refused 413 beyond it)
    scan_timeout_s: int = 300  # TP_SCAN_TIMEOUT_S: wall-clock cap of one scan job, fetching included
    scan_workers: int = 2  # TP_SCAN_WORKERS: scan jobs that run at once in one API process
    scan_memory_mb: int = 2048  # TP_SCAN_MEMORY_MB: address-space limit of the scan's child process (enforced on Linux, where the product runs; 0 = none)
    scan_repo_hosts: str = "github.com,gitlab.com"  # TP_SCAN_REPO_HOSTS: the repository hosts a scan may fetch from (the egress gateway holds the matching network allow-list)
    expose_openapi: bool | None = None  # default: on in dev/test, off in prod
    # ---- observability
    metrics_token: str | None = None  # TP_METRICS_TOKEN: if set, /metrics requires "Authorization: Bearer <token>" (else private peer only)
    # ---- database pool and limits (Postgres). A request that cannot get a connection fails fast; a statement that runs too long, a lock wait that drags on
    # and a transaction left open are ended by the SERVER, so one stuck request can never pin the pool or a lock for minutes.
    db_pool_size: int = 20  # TP_DB_POOL_SIZE: persistent connections per API process
    db_max_overflow: int = 20
    db_pool_timeout_s: float = 10.0  # waiting for a free connection longer than this = 503, not an unbounded queue
    db_pool_recycle_s: int = 1800
    db_statement_timeout_ms: int = 30_000
    db_lock_timeout_ms: int = 5_000
    db_idle_in_transaction_timeout_ms: int = 60_000
    max_inflight: int = 0  # TP_MAX_INFLIGHT: requests being served at once per process; 0 = the DB pool size (see InflightLimitMiddleware)
    ingest_inflight: int = 0  # TP_INGEST_INFLIGHT: of those slots, how many /v1/ingest requests may use (0 = a third, at least 2); the console keeps the rest
    inflight_wait_s: float = 1.0  # TP_INFLIGHT_WAIT_S: a CONSOLE request waits at most this long for a free slot, then 503 + a computed Retry-After (was 5 s: a request served late costs a full request of CPU and answers nobody)
    ingest_inflight_wait_s: float = 2.0  # TP_INGEST_INFLIGHT_WAIT_S: the same for /v1/ingest
    internal_inflight: int = 4  # TP_INTERNAL_INFLIGHT: slots for /internal/v1 (the investigation worker's tool calls), outside the console's adaptive limit
    internal_inflight_wait_s: float = 5.0
    adaptive_inflight: bool = True  # TP_ADAPTIVE_INFLIGHT=0 freezes the console/ingest limits at their maximum (the tiers and the wait cap still apply); see admission.py
    inflight_queue_budget_s: float = 0.25  # TP_INFLIGHT_QUEUE_BUDGET_S: a request is refused AT THE DOOR (503, X-Shed: queue_full) when the queue ahead of it already implies a wait longer than this ((queued + 1) x recent hold time / limit); 0 = off. Ingest gets twice this.
    inflight_queue_budget_tier1_s: float = 1.0  # TP_INFLIGHT_QUEUE_BUDGET_TIER1_S: the door budget of NORMAL (tier 1) console requests: a read that waits up to this long is better than a 503 on a contended host (gate r13: 6.8% tier-1 refusals in steady at 0.25 s while the wait p95 was 0.16 s). Tier 2 keeps TP_INFLIGHT_QUEUE_BUDGET_S; ingest keeps twice that.
    inflight_min: int = 4  # TP_INFLIGHT_MIN: the lowest the adaptive console limit goes
    inflight_tier0_reserve: int = 2  # slots beyond the console limit that only never-shed requests (auth, /me) may use
    ingest_queue_wait_ms: int = 3000  # a batch waits at most this long for its tenant's turn (ingest of one tenant is serialized); then 503 + Retry-After
    chromium_path: str | None = None  # TP_CHROMIUM_PATH: the Chromium/Chrome/Edge binary for server-side PDF (unset = look it up)
    chromium_no_sandbox: bool = False  # TP_CHROMIUM_NO_SANDBOX=1 only when the container runs as root without user namespaces
    pdf_timeout_s: float = 60.0  # TP_PDF_TIMEOUT_S: how long one PDF render may take (the WeasyPrint service in deploy/prod/pdf is set to 55 s, so this one outlasts it)
    pdf_renderer_url: str | None = None  # TP_PDF_RENDERER_URL: the WeasyPrint PDF render service (deploy/prod/pdf, http://pdf-renderer:3000, POST /convert/html); when set it is used INSTEAD of a local Chromium
    pdf_renderer_user: str | None = None  # TP_PDF_RENDERER_USER / TP_PDF_RENDERER_PASSWORD (or _FILE): HTTP basic auth for the sidecar
    pdf_renderer_password: str | None = None
    pdf_max_concurrency: int = 2
    pdf_queue_wait_s: float = 10.0  # how long an export waits for a free renderer slot before answering 503 busy
    otel_endpoint: str | None = None  # TP_OTEL_ENDPOINT: OTLP/HTTP collector base URL (e.g. http://otel-collector:4318); unset = tracing off
    otel_service_name: str = "triagepilot-api"
    otel_sample_ratio: float | None = None  # default 0.1 in prod, 1.0 elsewhere
    # ---- production profile (TP_ENV=prod): see prod_config.py for what is enforced at boot
    local_login: bool = False  # TP_LOCAL_LOGIN=1: password login stays enabled in prod as an audited break-glass path
    public_url: str | None = None  # the externally visible https origin of the console/API
    build_commit: str | None = None  # TP_BUILD_COMMIT: the git commit the image was built from (a build argument baked into the image); shown by GET /v1/admin/platform-status
    build_time: str | None = None  # TP_BUILD_TIME: when it was built (ISO 8601), same source
    redteam_report: str | None = None  # TP_REDTEAM_REPORT: the red-team result file the AI-agent-safety page reads. The prod image sets /app/AI/evals/reports/redteam_expanded.json (the one file it ships); a set path is used as it is (a missing file = "off"), unset = a source checkout's AI/evals/reports/ found by walking up from the package
    backup_status_url: str | None = None  # TP_BACKUP_STATUS_URL: the scheduled dump service's metrics endpoint (http://backup:9188/metrics in the prod compose); unset = not reported
    oidc_issuer: str | None = None  # OIDC provider issuer URL; unset = OIDC disabled
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None  # confidential client secret (optional for public PKCE-only clients)
    oidc_redirect_uri: str | None = None
    oidc_scopes: str = "openid profile email groups"
    oidc_role_map: str | None = None  # JSON: {"<group>": {"role": "...", "tenant": "<tenant id>"}}
    oidc_link_existing_by_email: bool = True  # link a pre-provisioned (SCIM) user by VERIFIED e-mail on first OIDC login
    refresh_ttl_s: int = 12 * 3600  # absolute session lifetime
    refresh_idle_s: int = 4 * 3600  # a session unused this long is dead
    require_reauth_for_approvals: bool = False  # tenant policy: demand a fresh X-Reauth-Token on approvals
    security_report_file: str | None = None  # TP_SECURITY_REPORT_FILE: the operator's JSON report (schema 1) with the open security exceptions and the last scan; GET /v1/admin/security-posture re-reads it on every request (at most 1 MiB, never through a symlink). Unset = both parts "not_reported"
    seed_on_start: bool = False
    scheduler_enabled: bool = True  # in-process report scheduler tick (disabled in tests)

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


_generated_secret: str | None = None


def _apply_file_env() -> None:
    """Docker/Kubernetes secrets: ``TP_X_FILE=/run/secrets/x`` fills ``TP_X`` with the file's contents (trailing newline stripped) when TP_X is not set. Settings
    that are genuinely about a FILE (``TP_SECRETS_KEY_FILE``) are left alone: only ``<field>_FILE`` where ``<field>`` is a setting and ``<field>_file`` is not."""
    fields = set(Settings.model_fields)
    for key in list(os.environ):
        if not (key.startswith("TP_") and key.endswith("_FILE")):
            continue
        base = key[: -len("_FILE")]
        name = base[3:].lower()
        if name not in fields or f"{name}_file" in fields or base in os.environ:
            continue
        try:
            with open(os.environ[key], encoding="utf-8") as fh:
                os.environ[base] = fh.read().rstrip("\r\n")
        except OSError:
            raise RuntimeError(f"{key} points to a file that cannot be read") from None


_apply_file_env()


@lru_cache
def get_settings() -> Settings:
    return Settings()


def jwt_secret(settings: Settings | None = None) -> str:
    global _generated_secret
    s = settings or get_settings()
    if s.jwt_secret:
        return s.jwt_secret
    if s.env == "prod":
        raise RuntimeError("TP_JWT_SECRET must be set in prod")
    if _generated_secret is None:
        _generated_secret = secrets.token_urlsafe(48)
    return _generated_secret


_generated_run_secret: str | None = None


def run_token_secret(settings: Settings | None = None) -> str:
    global _generated_run_secret
    s = settings or get_settings()
    if s.run_token_secret:
        return s.run_token_secret
    if s.env == "prod":
        raise RuntimeError("TP_RUN_TOKEN_SECRET must be set in prod")
    if _generated_run_secret is None:
        _generated_run_secret = secrets.token_urlsafe(48)
    return _generated_run_secret
