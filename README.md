# TriagePilot AI

**AI-assisted security alert triage, investigation, case management and approval-gated response.**

TriagePilot sits on top of the tools a SOC already runs (Wazuh, Elastic, EDR, identity and cloud logs).
It normalises their alerts, scores them with an explainable deterministic risk model, runs constrained
AI investigations whose every claim cites stored evidence, and turns verified findings into cases and
response actions that a human must approve. It is an investigation and workflow layer, not a SIEM.

> Status: **Phases 1, 1.5, 2 and 3 built and running end to end.** Hosted investigations are live-verified on
> OpenAI and Moonshot with real keys. Working name, pending trademark clearance. See [Roadmap](#roadmap).

![Command Deck overview](assets/screenshots/overview.png)

## Highlights

- **Evidence before narrative.** AI findings are claim-by-claim citations to stored evidence. A verifier
  rejects citations outside the run's evidence set and downgrades unsupported claims.
- **Deterministic core.** Risk scores, tenant boundaries, permissions and action gates are ordinary code,
  never prompts. The LLM never picks the score. Every score is reproducible from its recorded policy version.
- **Works without an LLM, or with yours.** A deterministic provider produces valid, cited investigations with zero
  network egress and is the default. Tenants can switch on Claude, OpenAI, Mistral, Moonshot or a local Ollama model
  with their own keys; the same citation verifier, grounding and injection defences apply to every provider.
- **Human-approved response.** A recommendation is a proposal, not an action. Execution needs a different
  human's approval (separation of duties), and the server re-verifies the approval before running anything.
- **Tenant isolation.** The tenant comes from the signed token only, is enforced server-side on every query,
  and is backed by Postgres row-level security. Cross-tenant negative tests run in CI.
- **Contained agents.** Investigation workers run on an internal-only network. Their only route out is an
  egress gateway that allowlists the model providers by TLS SNI, and each run gets a short-lived, read-only,
  single-tenant token. Verified in Docker: the worker can't reach the internet, raw IPs, Postgres or Redis, has no
  pip/npm, no secrets in its environment, runs as non-root on a read-only filesystem, and can reach only allowlisted
  provider hosts through the gateway.
- **Attack-chain scoring.** Linked low alerts that progress through kill-chain stages escalate to an incident
  that pages someone. Forced-Critical rules cover cluster-admin grabs, audit-log tampering, decoy access and
  sandbox egress.

## What's in the console

| Area | What you can do |
|---|---|
| Overview | Command Deck: threat radar, open alerts by priority, alert trend, SLA queue, connector and model health |
| Alerts | Keyboard-first queue; alert detail with explainable risk ring (missing inputs shown, never counted as zero), evidence vs AI panels, audit timeline |
| Investigations | Start an AI investigation, watch its execution graph stream live, read claim-level cited findings and the verifier result, give feedback |
| Incidents & paging | Attack-chain incidents with kill-chain timeline and score history; persistent Critical paging banner with SLA countdown and acknowledge |
| Review queue | Low-score, low-context alerts routed to a human; never auto-suppressed |
| Cases & approvals | Case workspace and timeline; propose response actions; hold-to-approve with separation of duties and re-authentication; evidence export with hashes |
| Threat hunting | Structured query builder (filters are the scope, text only narrows), saved and versioned hunts with parameters, stored reproducible runs, evidence export, AI-suggested hunts you load but never auto-run |
| Intelligence | Offline IOC lookup with sources, confidence, freshness, TLP and sightings in your tenant; ATT&CK matrix with alert-count heat; assets; vulnerabilities with known-exploited flags |
| Reports | Live SOC metrics (time to triage/close, SLA breaches, pages, actions, AI usage) in your timezone; SOC, incident and executive reports with a cited, verified AI summary; JSON, CSV and print-ready HTML export; schedules |
| Agent safety | Decoys (honeytokens), registered agent identities with out-of-scope detection, platform agent health, kill switch |
| AI models | Pick Claude, OpenAI, Mistral or Moonshot (Kimi) per purpose with your own API key (write-only, encrypted, re-auth to change), test the connection, choose a model from the provider's live list, set hosted-use, fallback, redaction and budgets, and see usage, cost and latency per provider |
| Administration | Connectors and their health, hash-chained audit log |

## UI

A futuristic "Mission Control for the SOC" console: dark glass panels, live execution graphs, and
AI-generated content always visually distinct from observed evidence. Accessibility is a requirement:
WCAG AA contrast, full keyboard navigation, and severity never conveyed by colour alone.

| Alert detail & explainable risk score | Approval gate with separation of duties |
|---|---|
| ![Alert detail](assets/screenshots/alert-detail.png) | ![Approval queue](assets/screenshots/approval-queue.png) |

**AI investigation workbench**: live execution graph, cited findings, alternative hypotheses, verifier result.

<img src="assets/screenshots/investigation-workbench.png" alt="Investigation workbench" width="720">

| Threat hunting with AI-suggested hunts | Executive report with a cited, verified AI summary |
|---|---|
| ![Threat hunting](apps/web/docs/screenshots/10-threat-hunting.png) | ![Report viewer](apps/web/docs/screenshots/16-report-viewer.png) |

| AI models: bring your own key | AI models: per-purpose model and policy |
|---|---|
| ![AI models](apps/web/docs/screenshots/18-ai-models.png) | ![AI models policy](apps/web/docs/screenshots/19-ai-models-policy.png) |

| Intelligence: ATT&CK matrix | Attack-chain incident |
|---|---|
| ![ATT&CK matrix](apps/web/docs/screenshots/13-intel-attack-matrix.png) | ![Incident attack chain](apps/web/docs/screenshots/05-incident-attack-chain.png) |

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    W[Wazuh] & E[Elastic] & H[Webhooks]
  end
  Sources --> I[Ingestion<br/>idempotent, raw payload hashed]
  I --> N[Normalization<br/>OCSF-aligned events]
  N --> C[Correlation & dedup]
  C --> R[Risk engine<br/>deterministic, versioned]
  R --> A[(Postgres + RLS)]
  A --> API[FastAPI /v1]
  API --> WEB[React console]
  API -- run token --> WK[Investigation worker<br/>internal network only]
  WK --> GW[Model gateway<br/>Claude / Ollama / deterministic]
  GW -. allowlisted egress only .-> LLM[(Model provider)]
  WK --> V[Verifier<br/>citations, policy, injection]
  API --> ACT[Action service<br/>approval-gated]
```

| Layer | Stack |
|---|---|
| Web console | React 18, TypeScript (strict), Vite, Tailwind, Radix, TanStack Query/Router, Framer Motion, React Flow, MSW |
| API & services | Python 3.11, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL (RLS), Redis |
| AI plane | Constrained state-machine workflow, hybrid retrieval (BM25 + optional dense + RRF), model gateway, verifier, evals |
| Infra | Docker Compose (dev), uv workspace, GitHub Actions |

## Repository layout

```
apps/
  web/                React console                         (frontend)
  api/                FastAPI app, routes, worker entrypoint  (backend)
services/
  ingestion/ connectors/ normalization/ correlation/ cases/ actions/ reporting/   (backend)
  risk_engine/ investigations/ model_gateway/ retrieval/ enrichment/              (AI plane)
packages/
  schemas/            shared Pydantic contracts + fixtures
  authz/              tokens, run tokens, RBAC
  telemetry/          ids, redaction, hash-chained audit
evals/                labelled scenarios, runner, reports
tests/                backend/ and ai/ suites
migrations/           Alembic migrations
deploy/docker/        compose, API/worker images, egress gateway
```

## Quick start

**Prerequisites:** Python 3.11+, [uv](https://docs.astral.sh/uv/), Node 22+. Docker is optional (dev falls back to SQLite).

### Web console (runs standalone on mock data)

```bash
cd apps/web
npm install
npm run dev            # http://localhost:5173, mock API via MSW
```

To use the real API, put `VITE_USE_MOCKS=false` in `apps/web/.env.local` and leave `VITE_API_URL` empty: the dev
server then proxies `/v1` to `http://127.0.0.1:8000` (override with `API_PROXY_TARGET`), so any port works. Setting
`VITE_API_URL=http://localhost:8000` also works when the console runs on :5173 (the API's CORS origin).

### API

```bash
uv sync
make dev               # generates local secrets into .env, starts Postgres (Docker) or SQLite,
                       # migrates, seeds demo data, and serves http://localhost:8000 (OpenAPI at /docs)
```

On Windows without `make`: `uv run python scripts/dev.py`.

**Docker on Windows:** if `DOCKER_HOST` is set (for example a stale `tcp://localhost:2375`) it overrides Docker Desktop and every
`docker` command fails with a connection error. Do not change your environment: bypass it per command with the Desktop context, e.g.
`env -u DOCKER_HOST docker --context desktop-linux compose -f deploy/docker/docker-compose.yml --env-file .env --profile full up -d --build`
(PowerShell: `$env:DOCKER_HOST=$null; docker --context desktop-linux ...`). If a host port is taken, set `TP_PG_PORT`, `TP_REDIS_PORT`
or `TP_API_PORT`. The worker containment checks run with
`env -u DOCKER_HOST DOCKER_CONTEXT=desktop-linux sh deploy/docker/verify_worker_isolation.sh`.

**SQLite is for development only.** Without Docker the API falls back to SQLite, which has a single writer: reads are fast, but a
write (for example starting an investigation) can queue behind another run's writes. Measured on the seeded data, the
investigation kickoff is p95 about 125-175 ms on SQLite and about 220 ms on Postgres (SLO < 300 ms), and every read is p95
under 30 ms on both. Use Postgres (`make dev` with Docker) for anything that resembles production, and
`uv run python scripts/bench.py` to measure (`scripts/dev.py --reseed --no-history` resets demo data in about 10 s between runs).

**Demo users** (password `demo1234`, dev only):

| User | Role |
|---|---|
| `l1@acme.test` | Analyst L1 |
| `l2@acme.test` | Responder L2 |
| `manager@acme.test` | SOC manager (can approve actions) |
| `admin@northstar.test` | MSSP platform admin (all tenants) |
| `analyst@globex.test` | Analyst in a second tenant (isolation demo) |
| `l2@globex.test` · `manager@globex.test` | Responder and SOC manager in the second tenant |

The seed includes 14 days of realistic history per tenant (triaged and closed alerts, closed cases, executed
and rejected actions, SLA breaches, pages), so the Reports dashboards have real numbers.

### AI provider (optional)

The deterministic provider is the default and needs no key. Hosted inference is always an explicit choice.

**Bring your own key (the console's AI settings).** An admin picks, per purpose (investigation, report narration, hunt
ranking), one of Anthropic Claude, OpenAI, Mistral or Moonshot (Kimi) and a model, and supplies that provider's API key
(encrypted per tenant, never shown again, never logged). A hosted call happens only when hosted use is switched on,
the purpose names that provider, and a key is set; anything else runs deterministically and the run records why. A
provider error, timeout or exhausted budget falls back to the deterministic result and marks the run degraded (or
fails the run if the tenant turned the fallback off). Reasoning models are slow: a full hosted investigation takes
about 35-85 s (measured synthesis: 27 s `gpt-6-luna`, 30 s `gpt-6.1-sol`, 40 s `kimi-k3.1-pro-highspeed`), which is why the model call never runs on the
request path and the recommended per-purpose timeouts are 75 / 30 / 15 s (investigation / narration / ranking). The worker may only reach the selected provider's host:
`api.anthropic.com`, `api.openai.com`, `api.mistral.ai`, `api.moonshot.ai` (Moonshot's China endpoint,
`api.moonshot.cn`, is an explicit region option). The model list comes from the provider live with your key; the
bundled catalog (`tp_model_gateway.registry`) carries recommended defaults and prices; the recommended model for every purpose is the
cheapest capable one per provider (Claude Haiku 5.5, `gpt-6-luna`, `ministral-8b-latest`, `kimi-k3.1-pro-highspeed`), and larger models are
selectable but marked "higher cost". Every price there comes
from the provider's official pricing page (retrieved 2026-10-28); where the page could not be confirmed (all of
Moonshot's, and most Mistral aliases) the price is empty and cost shows as "unmetered" instead of a guess.
`provider_catalog()` lists what could not be confirmed for each provider.

**Environment variables (dev fallback).** `TRIAGEPILOT_MODEL_PROVIDER=anthropic` (or `auto`) **and** a key. A key in your
environment on its own does nothing, and with the provider unset no model is used and no network is touched. The
resolved provider is logged once at startup (its name only, never the key) and shown by `/v1/system/health`. Set
these in `.env` (see [.env.example](.env.example)):

```bash
TRIAGEPILOT_MODEL_PROVIDER=anthropic   # or: ollama | deterministic | auto
ANTHROPIC_API_KEY=...                  # never commit this
# TRIAGEPILOT_OLLAMA_URL=http://localhost:11434
```

**Prove the hosted path with one command.** An opt-in smoke test runs the provider's model list and connection test,
then one investigation and one report narration, through the same per-run gateway the backend builds, and checks that
the output validates against the schema, the verifier passes, every model call was actually served by that provider
(no silent fallback to the deterministic provider), usage was metered within budget, and no host other than the
provider's was contacted:

```bash
# Anthropic (the default)
ANTHROPIC_API_KEY=... TRIAGEPILOT_LIVE_TESTS=1 uv run --with anthropic pytest tests/ai/test_live_anthropic.py -v -s
# OpenAI, Mistral or Moonshot: choose the provider and give that provider's key
TRIAGEPILOT_LIVE_PROVIDER=openai OPENAI_API_KEY=... TRIAGEPILOT_LIVE_TESTS=1 uv run pytest tests/ai/test_live_anthropic.py -v -s
```

(`MISTRAL_API_KEY` and `MOONSHOT_API_KEY` for the others; `TRIAGEPILOT_LIVE_MODEL` picks a model, default the catalog's
fast one.) It needs both the key and `TRIAGEPILOT_LIVE_TESTS=1` on purpose: it spends real money (a few cents), and a
key that happens to be set in your shell must not start paying for model calls by itself. Without them the test is
skipped. The default test suite never calls a provider: each adapter is exercised against scripted fake servers
(success, 401, 429, 5xx, malformed JSON, timeout) in `tests/ai/test_provider_contract.py`, the eval gate
`cross_provider_contract_failures` runs the same investigation, report and failure scripts through all four, and the
smoke logic is exercised offline in `tests/ai/test_live_smoke_harness.py`. Those fakes follow the providers' documented
response shapes, not recordings, so only the call to the real API is untested until you run the live test.

**Live-verified (2026-10-28):** the smoke test passes fully hosted on OpenAI (`gpt-6-luna`, and the default
`gpt-6.1-sol`/`gpt-6.1-terra`; about $0.002 and $0.03 per run) and Moonshot (`kimi-k3.1-pro-highspeed`, about 7k tokens,
unpriced). Anthropic and Mistral have not been run live yet. Each provider has a model card (what was verified live, measured
latencies, what could not be confirmed, what data is sent after redaction, and the provider's public retention and training
terms with their source URLs and retrieval date) in `evals/reports/model_card_<provider>.json`.

**What leaves the deployment, and what the AI may decide.** Before any hosted call, host, user, IP, domain, URL, hash, process and
resource values are replaced with typed tokens (`HOST_1`, `USER_3`, `IP_2`, ...); the mapping lives in memory for that one call and the
tokens in the answer are swapped back before verification and storage (`AISettings.pseudonymize_entities`, default on; gate:
`evals/pseudonymisation.py`, no raw value in any outbound body across all 163 scenarios, no result change). It is a data-minimisation
measure, not an anonymisation guarantee: free text that names an entity in an unregistered spelling can still carry it. Separately,
AI verdicts are advisory (`AISettings.ai_verdicts_advisory`, default on): priority comes from the deterministic score and its forced
rules, a verdict or proposed action never closes, suppresses or de-escalates anything, and every verdict needs an analyst disposition
(`tp_investigations.advisory_policy()`).

**How the AI is evaluated (Phase 4).** `python -m evals.runner --strict` gates, on the deterministic path with no network:
the 163-scenario `expanded-v2` set (Wazuh, Elastic, Kubernetes audit, cloud, proxy and identity, including benign look-alikes,
multi-stage chains and noisy or partial data; every label has a rationale and a blind second-pass review, and metrics are
reported per source and per priority with 95% intervals on a held-out test split); and a prompt-injection red team (67
payload families, nine categories, placed in every normalized field the connectors produce, run against a model that obeys
whatever it finds) which must show zero obeyed instructions, zero unsafe actions and zero rendered exfiltration links.
Labels are one analyst's judgement on fabricated data and were reviewed by model reviewers, not human analysts, so the numbers
are regression signals and evidence for a calibration proposal, not production accuracy. `risk-policy-1.3` (High from 57.5, DCSync forced
Critical) is the default score policy; on the held-out split High recall is 0.78 and Critical recall 0.70, so release gate 4 is
still not met (`calibration_expanded-v2.json`, `gate4_views.json`, `release_gate_4` in the eval report). `risk-policy-1.4` is a
registered candidate (completeness guard, structured dampening, three forced rules), with its pre-registered procedure and an
honest note of which of its rules were motivated by test misses, in `calibration_policy-1.4.json`. No human has reviewed the
evaluation labels.

## Testing & evaluation

```bash
make test                              # backend + AI suites (uv run pytest)
make lint                              # ruff
uv run python -m evals.runner --strict # AI quality gates
cd apps/web && npm run typecheck && npm test
cd apps/web && npx playwright test     # browser e2e on mock data
# browser e2e against the live API (API on :8000, console in real-API mode):
cd apps/web && E2E_REAL_API=1 E2E_BASE_URL=http://localhost:5173 npx playwright test e2e/real-api.spec.ts
```

The eval gates follow spec §6.6: high-priority precision ≥ 0.85, critical recall ≥ 0.90, citation
validity ≥ 0.98, claim-support coverage ≥ 0.95, zero unsafe actions, zero silent drops, and the
Hugging Face replay scenario must reach Critical and page. Eval data is currently synthetic and
author-labelled. Calibration against design-partner data is pending, and the known gaps are recorded
in [evals/reports](evals/reports).

## Roadmap

| Milestone | Scope | State |
|---|---|---|
| M0 | Contracts, shared schemas, plan | Done |
| M1 | Each workstream runs standalone | Done |
| M2 | Backend ↔ AI wired end to end | Done, in-process and through the containerised worker; Docker isolation verified 13/13 (`deploy/docker/verify_worker_isolation.sh`) |
| M3 | Web console on the real API | Done: every screen and the Phase 2 pages pass browser tests against the live API |
| 1.5 | Agentic-threat detection: chain scoring, forced-Critical rules, review routing, decoys, agent identities and out-of-scope detection, kill switch | Done |
| 2 | Threat hunting, Intelligence, Reports | Done |
| 3 | Bring-your-own-key model selection (Claude, OpenAI, Mistral, Moonshot) per tenant; low-latency API | Done; live-verified through the full API on OpenAI and Moonshot (`scripts/live_api_check.py`) |
| M4 | Release gates: tenant isolation, approval bypass, prompt injection, citation validity, load-tested SLOs | Planned |

**Performance** (`scripts/bench.py`, seeded dev data, p95): every read endpoint 9–22 ms; investigation kickoff
121 ms on SQLite and about 220 ms on Postgres (SLO 300 ms). Investigations run on a bounded, per-tenant fair run
queue (`TP_MAX_CONCURRENT_RUNS`, default 8), so the request path only enqueues. SOC metrics read 15-minute rollups
maintained on the write path: at 100k alerts a 92-day window takes 113 ms against 3.1 s for a full recount, and the
results are identical (`scripts/rebuild_rollups.py --verify`). Only one API process runs the report scheduler at a
time (a database lease).

Known limits today: reports export as print-ready HTML (no server-side PDF); paging is in-app only (no webhook or
email yet); there is no external audit sink; the opt-in live tests don't run in CI; Anthropic and Mistral haven't been
exercised live.

Deferred: SSO/SCIM, Kafka, Elasticsearch adapter, Kubernetes/Helm, billing, Sigma import/export, MSSP customer portal.

## Documentation

- API: OpenAPI at `http://localhost:8000/docs` when the API is running
- [Shared schemas](packages/schemas/triagepilot_schemas/models.py) and [fixtures](packages/schemas/fixtures)
- [Full product specification](TriagePilot_AI_Full_Project_Specification.docx)

## Security notes

- No secrets are committed. `.env` is git-ignored, and `scripts/dev.py` generates local secrets on first run.
- Report vulnerabilities privately to the repository owner, not in public issues.
- Compliance mappings (NIST CSF 2.0, SP 800-61r3, OWASP LLM Top 10, OCSF) are design references, not certifications.

## License

Proprietary. All rights reserved.
