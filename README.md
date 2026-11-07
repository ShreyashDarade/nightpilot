# TriagePilot AI

**An AI assistant for security teams: it sorts the flood of security alerts, works out which ones are real threats,
gathers the evidence, and helps people respond, with a human approving every action.** Under the console it is a
deterministic, reproducible risk-and-correlation engine and an evidence-verified investigation engine; see
[Engineering core](#engineering-core).

![TriagePilot Command Deck: open alerts by priority, a critical page banner, SLA queue and system health](assets/screenshots/usecase-01-overview.png)

## In plain English

**The problem.** Every company's computers, networks and cloud accounts produce a constant stream of security
warnings ("alerts"): a strange login, a suspicious file, a password typed wrong fifty times. A typical security team
gets thousands a day. Most are harmless, but a few are the start of a real attack, and finding those few by hand is
slow, tiring and easy to get wrong. Real attacks get missed because people are buried in noise.

**What TriagePilot does.** It works like a tireless junior analyst who sits next to the security team:

1. **Collects** the alerts from the security tools the company already uses, and puts them all in one place, in one format.
2. **Sorts them by danger.** Each alert gets a risk score from 0 to 100, with a plain explanation of *why*
   (for example "this server is critical" or "this login came from a new country"). The score comes from fixed,
   checkable rules, not from AI guesswork, so the same alert always gets the same score.
3. **Connects the dots.** Several small, harmless-looking alerts can be steps of one attack (a phishing email, then a
   stolen login, then data being copied out). TriagePilot links them into a single "incident" and raises the alarm,
   paging a person when it is serious.
4. **Investigates.** On request, an AI investigator gathers the facts and writes up what probably happened. Every
   statement it makes points to the evidence it came from, and a checker throws out anything it can't back up.
5. **Helps respond, with a human in charge.** It can suggest actions such as "lock this account" or "isolate this
   laptop", but nothing happens until a person approves it, and a second person must sign off on risky actions.
6. **Keeps a record.** Every decision, approval and action is logged in a tamper-evident audit trail, and the team
   gets reports on how fast threats are handled.

**Who it's for.** Security operations teams (often called a *SOC*, "security operations centre") inside a company,
and service providers who watch the security of many client companies at once. Each client's data stays fully
separate from every other client's.

**Why it's useful.**
- Analysts spend their time on the alerts that matter, instead of wading through noise.
- Real attacks surface faster, because related alerts are joined up and scored together.
- AI does the legwork, but people stay in control: it never takes action on its own, and it always shows its evidence.
- It works with or without outside AI services. Companies can plug in their own AI provider (Claude, OpenAI,
  Mistral or Moonshot) with their own key, or run with no external AI at all.

**What it is not.** It doesn't replace the tools that collect security logs (such as Wazuh or Elastic); it sits on
top of them. And it doesn't replace security analysts; it makes them faster and more accurate.

**Words you'll see below:** an *alert* is one warning from a security tool; an *incident* is a group of related
alerts that look like one attack; a *case* is the team's working file for handling an incident; a *tenant* is one
customer organisation, whose data is kept separate from everyone else's.

## How it works

From a raw alert to a safe, approved response in six steps. Steps 1-3 and 5-6 are ordinary, checkable code; AI only
helps in step 4, and a person decides at every point that matters.

```mermaid
flowchart LR
  A["1. Collect<br/>Wazuh, Elastic, webhooks<br/>→ one standard format"] --> B["2. Score<br/>0-100 risk score from<br/>fixed rules, with reasons"]
  B --> C["3. Connect<br/>related alerts become<br/>one incident; critical pages"]
  C --> D["4. Investigate (AI)<br/>evidence-cited findings,<br/>checked by a verifier"]
  D --> E["5. Respond<br/>analyst proposes,<br/>a different person approves"]
  E --> F["6. Record<br/>tamper-evident audit log,<br/>reports and metrics"]
```

1. **Collect.** Connectors pull alerts from the security tools the customer already runs and normalise them, so a
   Wazuh SSH alert and an Elastic PowerShell alert look the same inside.
2. **Score.** Each alert gets a 0-100 risk score from a versioned rule policy, with the reasons shown
   ("critical server", "known-exploited vulnerability", "login from a new country"). The same alert always gets the
   same score, and any old score can be reproduced exactly.
3. **Connect.** Alerts that share a user, host or address are linked. When linked alerts step through the stages of an
   attack (phishing, stolen login, lateral movement, data theft), they become one **incident**, which can escalate to
   Critical and page the on-call analyst even though each alert on its own looked minor.
4. **Investigate.** On request, the AI investigator gathers the alert's evidence and writes up what happened (below).
5. **Respond.** An analyst proposes an action (isolate a host, disable an account, block an address). A manager who did
   not propose it must approve it, re-confirming their identity, before it runs through the customer's EDR or SOAR tool.
6. **Record.** Every view of raw evidence, every decision, approval and action goes into a hash-chained audit log, and
   reports show time to triage, time to close and SLA breaches.

## What the AI does, and what it never does

| The AI does | How it is kept honest | The AI never does |
|---|---|---|
| Reads an alert's evidence and writes up what probably happened, as a list of separate findings | Every finding must cite the stored evidence it came from; a verifier throws out claims the evidence does not support | Set or change a risk score: scores come only from the rule policy |
| Proposes the next checks and a likely verdict (true positive, benign, needs review) | Verdicts are advisory: an analyst must record the decision | Close, suppress or downgrade an alert |
| Suggests threat hunts and drafts report summaries | Suggested hunts are loaded for a person to run, never run automatically; report summaries are cited and verified | Take a response action on its own |
| Resists attacks hidden in the data it reads | Prompt-injection defences tested against 67 attack families in every field connectors produce: 0 instructions obeyed | Send data anywhere except the one model provider the tenant chose |

**Which AI.** A built-in deterministic engine produces valid, cited investigations with no external AI and no network
access at all. A tenant can instead choose Claude, OpenAI, Mistral or Moonshot per purpose with its own API key; host
names, users and addresses are replaced by placeholders before a hosted model sees them, and the same verifier and
defences apply to every provider.

> **Status:** All phases are built and verified end to end on the Docker production stack: single sign-on, the Wazuh
> and Elastic connectors, AI investigations, two-person approvals, notifications, the tamper-evident audit log and a
> backup-and-restore drill (see [Roadmap](#roadmap)). Load-tested rating: **35 events/s sustained with 70 events/s
> bursts on a 6-core machine**, every response-time target met in repeated runs; [Sizing](#sizing) gives larger
> deployments. Disclosed limits: risk-score recall on the evaluation set is below its target, so every AI and score
> verdict is advisory and reviewed by a person; bundled third-party licences are listed in `THIRD_PARTY_NOTICES.txt`.
> Working name, pending trademark clearance.

## Engineering core

The console is the surface; the product's technical core is a set of engines written for this problem, each held to a
correctness property that is checked by a tool in this repository.

| Engine | What it solves | How correctness is held |
|---|---|---|
| Deterministic risk engine (`Backend/risk_engine/tp_risk_engine/`) | A 0-100 score from versioned rule policies with explained factors, missing inputs kept separate from zeros | Every score stores its policy version and inputs and is reproducible exactly (`GET /v1/alerts/{id}/score/reproduce`); calibrated on a 163-scenario held-out set (`AI/evals/expanded`, `AI/evals/reports`) |
| Incremental scoring (`tp_risk_engine/incremental.py`, `AlertScoreState`) | Re-scoring an alert on each new event in O(1) instead of re-reading its history | The incremental state must equal a full rescore of the same events, in any arrival order |
| Attack-chain scoring (`tp_risk_engine/chain.py`) | Linked alerts that step through kill-chain stages escalate an incident with stage bonuses, capped, with forced-Critical rules | Deterministic for a given component; a per-alert stage cache absorbs new events without rescanning and declines (falls back to a full scan) whenever it cannot prove the same answer |
| Correlation at volume (`Backend/api/triagepilot_api/detection/correlation_bound.py`, `posting.py`, `incidents.py`) | Linking alerts that share users, hosts and addresses without "hub" values (a NAT address, a service account) chaining everything into one giant incident | Per-entity fan-out caps with an exception for alerts that carry ATT&CK techniques, a component-size cap, deterministic merge order; the replay harness (`AI/evals/incident_equivalence.py`) runs the same event stream through two code versions and requires identical incidents, pages and notifications |
| Asynchronous intake (`intake.py`, `incident_refresh.py`) | 70 events/s bursts on a 6-core node: batched consumers, one writer per tenant, incident recomputation deferred and debounced off the write path | Durable dirty marks written in the same transaction as the alerts (crash-safe), bounded lag with backpressure; load-gated by `scripts/loadtest` |
| Evidence-cited investigations (`AI/investigations/`) | A typed multi-step workflow (route, triage, plan, tools, retrieve, synthesize, verify) with budget and deadline guards | A verifier rejects any claim not supported by the run's own evidence; red-teamed with 67 prompt-injection families placed in every normalized field (`AI/evals/redteam`, 0 obeyed) |
| Hybrid retrieval (`AI/retrieval/tp_retrieval/index.py`) | Runbook and knowledge search combining BM25 and embeddings | Reciprocal-rank fusion (`rrf_fuse`) of the lexical and vector rankings |
| Model gateway (`AI/model_gateway/`) | Calling Claude, OpenAI, Mistral or Moonshot safely per tenant | Policy routing, pseudonymisation before any hosted call, bounded retries with backoff, a per-provider circuit breaker and a deterministic fallback that keeps the workflow running |
| Admission control (`Backend/api/triagepilot_api/core/admission.py`) | Recovering from overload instead of collapsing into it | A gradient concurrency controller that shrinks only on service-time inflation, tiered shedding of expensive pages, fail-fast queue budgets |
| Tamper-evident audit (`audit.py`, `audit_sink.py`) | An append-only, hash-chained record of every action, shipped to object-locked storage | Chained off the request path by a leased single writer; tampering, deletions and a stalled chainer are detected (`AI/evals/audit_chain_scenarios.py`) |
| Leader election (`leases.py`) | Exactly one scheduler, chainer and sweeper across API replicas | Row leases with TTL renewal and race handling in Postgres |

## A real example, step by step

The screenshots below are the running console with its demo data (tenant "Acme Retail"). They follow one attack from
the first alert to an approved response.

**The situation.** An employee, bob.smith, clicks a phishing link on his laptop `acme-ws-014`. Encoded PowerShell runs,
his account logs in through the VPN, and the attacker then opens admin shares on other machines. Each security tool
raises its own alert, and none of them looks alarming on its own.

**1. The analyst starts the day on the Command Deck.** Open alerts by priority, the SLA queue, connector health and a
red page banner for a critical incident are on one screen.

**2. The alert queue is already sorted by danger.** 108 alerts, highest risk first, each with its priority, risk score,
status, owner and ATT&CK technique tags, so the analyst works the top of the list instead of all of it.

![Alert queue sorted by risk](assets/screenshots/usecase-02-alert-queue.png)

**3. Every score explains itself.** "Lateral Movement: Remote SMB Admin Share Access" on `acme-ws-014` scores 62 (High)
under the versioned policy `risk-policy-1.4`. The reasons are listed: source severity, asset criticality, behavioural
anomaly, exposure. Inputs the system does not have yet are shown as missing, never counted as zero.

![Alert detail with an explainable risk score](assets/screenshots/usecase-03-alert-detail-risk.png)

**4. Four small alerts add up to one critical incident.** TriagePilot linked the phishing click (initial access), the
encoded PowerShell (execution), the VPN login (credential access) and the admin-share access (lateral movement) into one
incident. The first alert scored only 56; the chain together reached 92, became Critical and paged the on-call analyst.

![Attack-chain incident: four kill-chain stages](assets/screenshots/usecase-05-incident-chain.png)

**5. The AI investigation explains what happened, with evidence.** The investigation runs through route, triage, plan,
tools, retrieval, synthesis and verification. Its verdict (true positive, 90% confidence) is advisory: the analyst must
accept, amend or reject it. Every numbered finding cites the evidence it came from, and the verifier confirms 100% of
the citations point at real evidence. This run used the built-in engine; a tenant can switch to Claude, OpenAI, Mistral
or Moonshot with its own key.

![AI investigation with cited findings and a verified result](assets/screenshots/usecase-04-investigation.png)

**6. The analyst hunts for anything else on that laptop.** A threat hunt for host `acme-ws-014` over seven days returns
seven matching events in 3 ms, including the phishing click and the PowerShell, and the related alerts.

![Threat hunt for the affected host](assets/screenshots/usecase-09-hunting.png)

**7. A response needs two people.** Responder Marcus Webb proposed "Isolate host acme-ws-014", with its expected
effect, blast radius, rollback and the evidence behind it. It now waits in SOC manager Elena Duarte's approval queue:
she records her reason and holds the button to approve. Nobody can approve their own request, and nothing runs before
approval.

![Approval of the isolate-host action by a second person](assets/screenshots/usecase-06-case-approval.png)

**8. Managers see how the team is doing.** SOC metrics for the last seven days: alerts ingested, time to triage and to
close, SLA breaches, pages, AI investigations and their citation validity, top ATT&CK techniques and response outcomes.

![SOC metrics report](assets/screenshots/usecase-07-report.png)

**9. Each customer chooses its own AI, or none.** Administrators bring their own key for Claude, OpenAI, Mistral or
Moonshot per purpose, or run on the built-in deterministic engine with no external AI at all.

![AI model settings: bring your own key](assets/screenshots/usecase-08-ai-models.png)

The console follows a dark "mission control" design with AI-generated content always marked apart from observed
evidence, WCAG AA contrast, full keyboard navigation, and severity never shown by colour alone.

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

## Why it can be trusted (design principles)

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
| Web console | React 18, TypeScript (strict), Vite, Tailwind, Radix, TanStack Query/Router, Framer Motion, React Flow |
| API & services | Python 3.11, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL (RLS), Redis |
| AI plane | Constrained state-machine workflow, hybrid retrieval (BM25 + optional dense + RRF), model gateway, verifier, evals |
| Infra | Docker Compose (dev), uv workspace, GitHub Actions |

## Repository layout

```
Backend/          the API and the services behind it
  api/              FastAPI app, routes, worker entrypoint
  ingestion/ correlation/ cases/ actions/ reporting/ risk_engine/
  schemas/          shared Pydantic contracts + fixtures
  telemetry/        ids, redaction, hash-chained audit
  authz/            tokens, run tokens, RBAC (imported by the API and the worker)
  migrations/       Alembic migrations (alembic.ini stays at the root)
Frontend/         the React console (Vite; always talks to a real API, no mock layer)
AI/               the AI plane
  investigations/ model_gateway/ retrieval/
  evals/            labelled scenarios, runner, reports, and redteam/
Connectors-MCP/   getting data in
  connectors/ normalization/ enrichment/
Security/         exceptions/ (the register and the owner's sign-off), scanners/ (one run_all.sh: static, live, supply-chain)
deploy/           compose, API/worker images, egress gateway, production stack, Helm chart
scripts/          dev, bench, load-test, backup and restore scripts
assets/           README screenshots
tests/            backend/ and ai/ suites
```

## Quick start

**Prerequisites:** Python 3.11+, [uv](https://docs.astral.sh/uv/), Node 22+. Docker is optional (dev falls back to SQLite).

### Web console (talks to a real API)

The console has no mock layer, no demo accounts and no mock identity provider: it always talks to a running API, so start
the API first (below), then:

```bash
cd Frontend
npm install
cp .env.example .env   # VITE_API_URL= (empty)
npm run dev            # http://localhost:5173, /v1 proxied to the API
```

With `VITE_API_URL` empty the dev server proxies `/v1` to `http://127.0.0.1:8000` (override with `API_PROXY_TARGET`), so any
port works. Setting `VITE_API_URL=http://localhost:8000` also works when the console runs on :5173 (the API's CORS origin).
Sign in with a real account of that API (the dev seed's users are listed below). Console tests are Playwright runs against a
live stack with real sign-in and real data (`E2E_BASE_URL=<edge> npm run e2e`, see `Frontend/README.md`).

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
| `auditor@acme.test` | Auditor (read-only compliance views) |
| `customer@acme.test` | Customer viewer (MSSP customer portal) |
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
ANTHROPIC_API_KEY=... TRIAGEPILOT_LIVE_TESTS=1 uv run --with anthropic pytest tests/ai/model_gateway/test_live_anthropic.py -v -s
# OpenAI, Mistral or Moonshot: choose the provider and give that provider's key
TRIAGEPILOT_LIVE_PROVIDER=openai OPENAI_API_KEY=... TRIAGEPILOT_LIVE_TESTS=1 uv run pytest tests/ai/model_gateway/test_live_anthropic.py -v -s
```

(`MISTRAL_API_KEY` and `MOONSHOT_API_KEY` for the others; `TRIAGEPILOT_LIVE_MODEL` picks a model, default the catalog's
fast one.) It needs both the key and `TRIAGEPILOT_LIVE_TESTS=1` on purpose: it spends real money (a few cents), and a
key that happens to be set in your shell must not start paying for model calls by itself. Without them the test is
skipped. The default test suite never calls a provider: each adapter is exercised against scripted fake servers
(success, 401, 429, 5xx, malformed JSON, timeout) in `tests/ai/model_gateway/test_provider_contract.py`, the eval gate
`cross_provider_contract_failures` runs the same investigation, report and failure scripts through all four, and the
smoke logic is exercised offline in `tests/ai/model_gateway/test_live_smoke_harness.py`. Those fakes follow the providers' documented
response shapes, not recordings, so only the call to the real API is untested until you run the live test.

**Live-verified (2026-10-28):** the smoke test passes fully hosted on OpenAI (`gpt-6-luna`, and the default
`gpt-6.1-sol`/`gpt-6.1-terra`; about $0.002 and $0.03 per run) and Moonshot (`kimi-k3.1-pro-highspeed`, about 7k tokens,
unpriced). Anthropic and Mistral are supported but not live-verified (not required for this release). Each provider has a model card (what was verified live, measured
latencies, what could not be confirmed, what data is sent after redaction, and the provider's public retention and training
terms with their source URLs and retrieval date) in `AI/evals/reports/model_card_<provider>.json`.

**What leaves the deployment, and what the AI may decide.** Before any hosted call, host, user, IP, domain, URL, hash, process and
resource values are replaced with typed tokens (`HOST_1`, `USER_3`, `IP_2`, ...); the mapping lives in memory for that one call and the
tokens in the answer are swapped back before verification and storage (`AISettings.pseudonymize_entities`, default on; gate:
`AI/evals/pseudonymisation.py`, no raw value in any outbound body across all 163 scenarios, no result change). It is a data-minimisation
measure, not an anonymisation guarantee: free text that names an entity in an unregistered spelling can still carry it. Separately,
AI verdicts are advisory (`AISettings.ai_verdicts_advisory`, default on): priority comes from the deterministic score and its forced
rules, a verdict or proposed action never closes, suppresses or de-escalates anything, and every verdict needs an analyst disposition
(`tp_investigations.advisory_policy()`).

**How the AI is evaluated (Phase 4).** `python -m evals.runner --strict` gates, on the deterministic path with no network:
the 163-scenario `expanded-v2` set (Wazuh, Elastic, Kubernetes audit, cloud, proxy and identity, including benign look-alikes,
multi-stage chains and noisy or partial data; every label has a rationale and a blind second-pass review, and metrics are
reported per source and per priority with 95% intervals on a held-out test split); and a prompt-injection red team (67
payload families, nine categories, placed in every normalized field the connectors produce, run against a model that obeys
whatever it finds) which must show zero obeyed instructions, zero unsafe actions and zero rendered exfiltration links. The injection tripwire scans text under known vendor descriptive keys
(Wazuh `sca.check.*`, `vulnerability.*`, `rule.description`) with stricter heuristics so benchmark and advisory prose is not flagged; that key list is an allowlist in
`tp_model_gateway/safety.py`, so a new vendor's descriptive fields must be added there (until then they are scanned in full and can over-flag).
Labels are one analyst's judgement on fabricated data and were reviewed by model reviewers, not human analysts, so the numbers
are regression signals and evidence for a calibration proposal, not production accuracy. `risk-policy-1.4` is the default score policy: 1.3's High threshold of 57.5 and DCSync rule, plus a completeness guard (a score-only High/Critical on thin
input is capped at Medium and reviewed), two structured dampeners (a well-formed change-ticket id on every event, or LSASS access by a signed process of an
allow-listed security vendor: a cap at Medium with human review, never a suppression) and an AWS root-login-without-MFA rule. On the held-out split High
precision is 1.00 and High recall 0.78, Critical recall 0.70, so release gate 4 is still not met (`calibration_policy-1.4.json`,
`calibration_expanded-v2.json`, `gate4_views.json`, `release_gate_4` in the eval report). The ticket check is format-only: a fake ticket id still lands at
Medium and in the review queue. 1.0-1.3 stay frozen and retrievable. Two further forced rules (web shell, Kubernetes-secret-theft-to-cloud) were written after
the held-out misses were known, so they are an opt-in rule pack (`candidate-critical-rules-2026-10`, `tp_risk_engine.with_rule_pack`), labelled not yet validated on
held-out data. The red team also runs behind a hosted-flagged adversary that only sees pseudonymised text. The evaluation label set was accepted by the product owner on 2026-10-29; no per-label human analyst review was performed (labels were reviewed by independent AI reviewers). That does not change the numbers or the advisory policy.
A password-spray / credential-stuffing signal is a second opt-in pack (`spray-signal-1.5`, policy `risk-policy-1.4+spray-signal-1.5`): a Medium floor, never High, when one source
address tries 10 or more accounts (or one account is tried from 10 or more addresses with 20 or more failures) inside four 15-minute buckets, across the events of ONE alert,
with a tenant label (`shared_egress`, `authorized_scanner`) exempting an address. It needs the users rolled up into one alert, so it cannot fire under today's per-user alert
fingerprint. It is measured on `spray-feed-v1` (26 feed-shaped scenarios, labels written before the rule existed, dev/test split by family, test scored once;
`AI/evals/reports/spray_feed_v1.json`): hostile alerts called Medium+ 4/5 against 1/5 for 1.4, none of the 8 held-out benign ones escalated. One author wrote data, labels and rule,
there is no human review, the samples are tiny, and a benign crowd behind an unlabelled shared address still fires (the allowlist exists for that). Not in any default.
Changes to how incidents are built are gated by a replay equivalence harness (`AI/evals/incident_equivalence.py`): the same deterministic event stream goes through a baseline tree and the
candidate tree, and every chunk's alerts, links, incidents, pages and notification counts must match (ids, timestamps and edge sides excluded); it also records per-phase CPU and statement
counts. For the deferred incident refresh it also runs the candidate drained (refresh run to idle after every chunk: exact, apart from collapsed score history) and lagged (refresh left
to its own due rule: each open incident must equal some earlier baseline state, and merged / closed rows, creation scores and the number of transient incidents are allowed to differ, because
they depend on when a drain happens). The chain scorer's stage cache can absorb new events or per-event stage hits without rescanning the alert (`StageCache.absorb`, `absorb_hits`,
`candidates_digest`), which the deferred refresh builds on.
### Sizing

A planning model for how many cores N ingest events/s and R reads/s need, from measurements on one laptop (12 logical / 6 physical cores, Docker Desktop). **Measured on a 12-logical-core
laptop; validate on your hardware.** "Core" is a physical core whose hyper-thread sibling is not busy with another hot thread.

* **Formula.** Intake: one consumer per tenant (a tenant's events are processed in order by one thread), `cpu_ms = (4 + 0.00045 * S) * 1.4` per event, where `S` is the events accumulated per
  tenant in the correlation window (1.4 is an allowance, derived from one full-stack gate run, for the Kafka thread, metrics and tracing; it was not measured separately); API: `(R + N/25) * 0.028` cores; Postgres: `0.0032 * (N + R + N/25)`; fixed
  services 0.3; headroom 1.3. `R` is the total over all API replicas.
* **Results** (2 tenants, `S` = 25,000 events per tenant, cores with headroom):

  | N events/s | R reads/s | physical cores |
  |---|---|---|
  | 25 | 6 | 1.5 |
  | 50 | 13 | 2.6 |
  | 50 | 30 | 3.3 |
  | 100 | 30 | 5.0 |
  | 100 | 60 | 6.2 |

  A tenant's ceiling is one core: about 114 events/s at `S` = 5k, 84 at 10k and 47 at 25k, so beyond that more cores do not help and the per-event cost (or the tenant split) has to change.
  With `S` = 10k the consumers need about 45% less.
* **Shared host: x2.4.** When the API, Postgres, the consumers and the load generator share cores (the laptop runs everything on 6 physical cores), every CPU-second costs about 2.4x more
  (six busy cores measured: CPU per event x2.3-2.5). Give the consumers and Postgres their own physical cores (Compose `cpuset`) to avoid it.
* **Limits.** (1) The intake curve was measured only up to ~26k events per tenant (about 9 minutes at 50 events/s per tenant); above that the formula is a linear extrapolation, not a
  measurement. (2) The event mix is a synthetic uniform generator (400 hosts, 250 IPs, 50 users per tenant), a hard case for the per-chunk reads; real data with locality should be cheaper.
  (3) The 1.4 allowance, the Postgres term and the 2.4 factor are single-machine, few-point calibrations (treat as +-50%). (4) Not covered: investigation / hunt / report workloads at high rates,
  backups and retention jobs.
* **Reproduce.** `AI/evals/perf/` holds the harness: `python -m evals.perf.pg_driver` builds a Postgres template and runs the curve (real intake path, load-test events, 50 events/s per tenant),
  `evals.perf.burn` adds busy-loop contention, `evals.perf.summarise` prints the tables; each module's docstring has the commands.

## Testing & evaluation

```bash
make test                              # backend + AI suites (uv run pytest)
make lint                              # ruff
uv run python -m evals.runner --strict # AI quality gates
cd Frontend && npm run typecheck && npm test
cd Frontend && E2E_BASE_URL=https://triagepilot.localhost:8443 npx playwright test   # browser e2e on the LIVE stack (real sign-in, real data)
```

The eval gates follow spec §6.6: high-priority precision ≥ 0.85, critical recall ≥ 0.90, citation
validity ≥ 0.98, claim-support coverage ≥ 0.95, zero unsafe actions, zero silent drops, and the
Hugging Face replay scenario must reach Critical and page. Eval data is currently synthetic and
author-labelled. Calibration against design-partner data is pending, and the known gaps are recorded
in [AI/evals/reports](AI/evals/reports).

**Platform checks** (need Docker; on Windows prefix `DOCKER="env -u DOCKER_HOST docker --context desktop-linux"` and run in Git Bash):

```bash
sh deploy/prod/bin/migrations_roundtrip.sh   # upgrade head -> downgrade base -> upgrade head on a throwaway Postgres (gate 6)
sh scripts/restore_drill.sh                  # backup -> fresh Postgres -> restore -> row-count/hash + migration-head check, RTO (gate 6)
sh scripts/restore_pitr_drill.sh             # WAL-G: crash the source, restore latest + to a timestamp; prints RPO and RTO
TP_COMPOSE="docker compose -p tp-prod -f deploy/prod/docker-compose.yml" sh deploy/docker/verify_worker_isolation.sh
sh Security/scanners/run_all.sh static        # pip-audit, npm audit, bandit, gitleaks, trivy (gate 2); `live` adds the TLS/header check, ZAP, nuclei, schemathesis
python deploy/prod/bin/build_security_exceptions.py deploy/prod/out/security --verify   # every open finding is accepted
sh scripts/loadtest/gate.sh                  # release gate 5 in one command: boot + seed + mixed load + burst -> PASS/FAIL
sh scripts/loadtest/run.sh step              # k6 ingest staircase over TLS (needs docker-compose.loadtest.yml)
EPS=500 sh scripts/loadtest/run.sh steady    # mixed load + 2x burst + recovery time (gate 5; exit 1 on any SLO miss)
sh scripts/loadtest/run.sh reads             # hot reads only
python deploy/prod/bin/connector_e2e.py      # SIEM connectors end to end. NEEDS the load-test overlay (docker-compose.loadtest.yml: seeded demo tenants and the audited break-glass
                                             # login, never for production) plus --profile siem, and runs inside the edge network (see its docstring). A bootstrap-only stack has no
                                             # local users, so this script cannot sign in there.
docker run --rm --entrypoint promtool -v "$PWD/deploy/prod/observability/prometheus:/p:ro" -w /p/tests \
  quay.io/prometheus/prometheus:v3.4.1 test rules triagepilot_test.yml   # every alert fires on its fault
```

CI (`.github/workflows`): `ci.yml` (backend, web, AI gates), `security.yml` (pip-audit, npm audit, bandit, gitleaks; weekly
too), `deploy.yml` (builds every prod image, runs trivy and fails on any finding not fixed or accepted in
`Security/exceptions/register.json`; boots the core prod stack and checks `/readyz` over TLS, the edge behaviour, worker
containment, the dump restore drill, the WAL-G point-in-time drill and the migration round-trip; lints/validates the Helm chart).

## Deploying to production

The production-shaped stack lives in `deploy/prod` (Docker Compose, project `tp-prod`) and `deploy/helm/triagepilot`
(Kubernetes). Every integration runs against a local stand-in, so going live means changing configuration, not code.

**Prerequisites:** Docker 24+ with Compose v2.20+, 6 CPUs / 8 GB for the core stack (12 CPUs / 16 GB with every profile),
`openssl`, and `age` (or Docker, which `init-secrets.sh` falls back to). On Windows use Git Bash and bypass a stale `DOCKER_HOST`
as described under Quick start.

```bash
sh deploy/prod/init-secrets.sh                      # random secrets into deploy/prod/secrets/ (git-ignored, never printed),
                                                    # and deploy/prod/.env from .env.example (non-secret settings)
docker compose -p tp-prod -f deploy/prod/docker-compose.yml up -d --build --wait            # core stack
docker compose -p tp-prod -f deploy/prod/docker-compose.yml --profile idp up -d              # + Keycloak (OIDC stand-in)
#   --profile siem (Elasticsearch 8 + Wazuh manager and indexer), --profile heavy (idp + siem)
docker compose -p tp-prod -f deploy/prod/docker-compose.yml exec -T caddy \
  cat /data/caddy/pki/authorities/local/root.crt > deploy/prod/certs/caddy-root.crt          # trust this CA locally
curl --cacert deploy/prod/certs/caddy-root.crt https://triagepilot.localhost:8443/readyz      # (Windows curl: add --ssl-no-revoke)
```

**Step 1 after the first boot: create the first tenant.** A migrated database has no tenants, and nobody can sign in until one exists: OIDC creates a user at their first
sign-in from the groups in their ID token, but only into tenants that already exist (otherwise the sign-in is refused with `no_mapped_groups`). The supported way is the `bootstrap`
one-shot (`python -m triagepilot_api.tenancy.bootstrap`; the API waits for it). Before `up`, set in `deploy/prod/.env`:

```bash
TP_OIDC_ROLE_MAP='{"soc-admins":{"role":"admin","tenant":"tnt_acme"}}'   # IdP group -> role in a tenant (add the analyst/responder/... groups too)
TP_BOOTSTRAP_TENANT_ID=tnt_acme          # 3-64 characters: letters, digits, _ and -
TP_BOOTSTRAP_TENANT_NAME="Acme Security"
TP_BOOTSTRAP_ADMIN_GROUP=soc-admins      # optional but recommended: the group whose members administer the tenant
# TP_BOOTSTRAP_REGION=eu-west-1          # optional
```

or run it later against a running stack: `docker compose -p tp-prod -f deploy/prod/docker-compose.yml run --rm -e TP_BOOTSTRAP_TENANT_ID=tnt_acme -e TP_BOOTSTRAP_TENANT_NAME="Acme Security" bootstrap`
(add `-e TP_BOOTSTRAP_ADMIN_GROUP=soc-admins` to check the role map). It is **idempotent** (an identical tenant that already exists is left alone), it **never overwrites** (an existing tenant
with a different name, region or status is refused, exit 4), it is **audited** (the tenant and one `tenant.bootstrap` audit event are written in one transaction) and with
`TP_BOOTSTRAP_ADMIN_GROUP` it **refuses to run (exit 3) unless `TP_OIDC_ROLE_MAP` maps that group to `admin` for the tenant**, printing the entry to add; without it, it warns when no group is
an admin of the tenant. It creates no user, no password and no local-login path (`TP_LOCAL_LOGIN` stays `0`): the first admin is whoever signs in through the IdP with that group.
With no tenant requested it does nothing, so it is safe on every `up`.

The console is at `https://triagepilot.localhost:8443`. What runs:

| Layer | Services |
|---|---|
| Edge | Caddy 2.11.7, built from source with a current Go (TLS: its own CA for `*.localhost`, ACME for a real `TP_DOMAIN`; HSTS, strict CSP with no `unsafe-inline`, Brotli/gzip precompressed assets, `/metrics` and the API docs never exposed) |
| App | `migrate` (owner role, then exits), `config-check` (the API's prod validation, fails the deploy on any problem), `api` (`TP_ENV=prod`, non-owner role so RLS applies; ingest is async: stored + queued, HTTP 202), `intake-worker` (consumes the queue: normalizes, scores, correlates; `TP_INTAKE_CONSUMERS` threads, scale with `--scale intake-worker=N`), `investigation-worker` + `egress-gateway` (internal-only network, SNI allowlist), `pdf-renderer` (WeasyPrint, no browser engine; see below) |
| Data | Postgres 16.15 + pgvector with continuous WAL archiving (WAL-G), Redpanda (Kafka API: the durable intake queue, `TP_QUEUE_BACKEND=kafka`), Redis 7 (password), MinIO (S3: `tp-backups` versioned, `tp-audit` object-locked, `tp-exports`), MailHog (SMTP) |
| Ops | `backup` (scheduled encrypted pg_dump), `walg-basebackup` (daily WAL-G base backups + retention), OpenTelemetry collector, Prometheus, Alertmanager (mails via MailHog), Grafana, postgres-exporter |
| Profiles | Keycloak 26 (`idp`); Elasticsearch 8 with security on, Wazuh manager 4.12 (API), Wazuh indexer and a real Wazuh agent (`siem`). The SIEM services sit on internal networks (`siem`, `siem_agent`), not on the backend network: `Security/scanners/siem_isolation_check.sh` proves it with real connection attempts (23 checks). The lab indexer runs without its security plugin (plain HTTP, reachable only on `siem`); `deploy/prod/docker-compose.indexer-security.yml` switches on HTTPS, accounts and least-privilege roles (`Security/scanners/indexer_security_check.sh`, 20 checks) and is applied once the connectors authenticate to it |

`docker compose ... --profile heavy up -d --wait` (everything: `idp` + `siem`) succeeds: the Elasticsearch setup service reports healthy once it has finished and then idles, instead of exiting,
because a one-shot container that nothing waits for makes `up --wait` fail ("exited (0)"). Every other one-shot (`migrate`, `bootstrap`, `config-check`, `ca-bundle`, `minio-setup`, `volume-init`) is
something a long-running service waits for.

**Response actions in the bundled stack.** Approved response actions (isolate a host, disable an account, block an IP) go to the tenant's response connector. In the bundled stack that can be the in-process **mock EDR** (a connector of type `mock_edr`; the seeded demo tenants have one), which executes nothing outside the stack. A tenant created by `bootstrap` has NO connectors, so its approved actions are refused with `CONNECTOR_UNAVAILABLE` until an admin adds a real response bridge (a `webhook_action` connector pointing at their EDR's action endpoint; a real bridge always wins over the mock) or, for a demonstration, a `mock_edr` connector.

Images are pinned. Base images come from the ECR Public mirror of the Docker official images by default (no Docker Hub rate
limit); set `TP_BASE_REGISTRY=docker.io/library` to build from Docker Hub instead, as CI does (ECR rate-limits shared runners). Our
own images are always built, never pulled (services that reuse one have `pull_policy: never`), and
containers run non-root with read-only root filesystems, `cap_drop: ALL`, `no-new-privileges`, healthchecks and resource
limits (exceptions, each commented in the compose file: the egress gateway's nginx master, Elasticsearch, Wazuh and Keycloak).
Secrets are Docker secret files, read at start by `deploy/prod/bin/with-secrets.sh` or by the image's own `*_FILE` support,
and never placed in compose, images or `docker inspect` output.

**Identity provider.** The Keycloak stand-in imports `deploy/prod/keycloak/realm-triagepilot.json`: a public SPA client
(`triagepilot-spa`, authorization code with mandatory PKCE S256), a confidential `triagepilot-api` client, and test users whose
groups map to role and tenant through `TP_OIDC_ROLE_MAP` (in `deploy/prod/.env`). `deploy/prod/keycloak/pkce_check.py` signs
each test user in through the real IdP and the API callback (instructions at the top of the file). For your IdP, register a
client with redirect URI `<TP_PUBLIC_URL>/auth/callback`, a `groups` claim in the ID token, and set:

| To change | Variables (`deploy/prod/.env` unless noted) |
|---|---|
| Domain / TLS | `TP_DOMAIN`, `TP_PUBLIC_URL`, `TP_HTTPS_PORT=443`, `TP_HTTP_PORT=80`, `TP_BIND=0.0.0.0`, `TP_ACME_EMAIL`; or your certificate with `TP_CADDY_TLS="tls /certs/fullchain.pem /certs/privkey.pem"` |
| IdP | `TP_OIDC_ISSUER`, `TP_OIDC_CLIENT_ID`, `TP_OIDC_ROLE_MAP`; client secret in `secrets/keycloak_api_client_secret`; keep `TP_LOCAL_LOGIN=0` |
| SMTP | `TP_SMTP_HOST`, `TP_SMTP_PORT`, `TP_SMTP_FROM`, `TP_SMTP_STARTTLS=1`; alert mail: `observability/alertmanager/alertmanager.yml` |
| S3 | `TP_S3_ENDPOINT`, `TP_S3_REGION`, `TP_S3_APP_ACCESS_KEY` + `secrets/minio_app_secret_key`; backups: `TP_BACKUP_S3_ENDPOINT`, `TP_BACKUP_S3_ACCESS_KEY`, `secrets/minio_backup_secret_key` |
| Wazuh / Elastic / Kafka | Connectors are configured per tenant (`POST /v1/connectors`): Wazuh reads your **indexer** (`wazuh-alerts-*`, a read-only role), Elastic reads Kibana's detection API or `.alerts-security.alerts-*`; add their hosts to `TP_OUTBOUND_ALLOW` when they are private. The lab Wazuh indexer runs without its security plugin (`deploy/prod/wazuh/indexer.yml`), which production must not copy. `TP_KAFKA_BOOTSTRAP` is the async intake's queue |
| Outbound allowlist | `TP_OUTBOUND_ALLOW`: private hosts the SSRF guard may reach (defaults to the local stand-ins) |

**Backups and restore.** The `backup` service runs `pg_dump` daily (`TP_BACKUP_INTERVAL_S`) inside an exported snapshot,
computes a per-table row-count/hash manifest in the same snapshot, encrypts with `age` to a public key (the backup job cannot
decrypt), uploads to S3, verifies the upload by hash and deletes objects older than `TP_BACKUP_RETENTION_DAYS`. It exports
metrics, and `TPBackupFailed`/`TPBackupStale` alert on them. `sh scripts/backup_now.sh` takes one now; `sh scripts/restore_drill.sh`
proves a restore end to end and prints the RTO. The decryption key is `secrets/backup_age_identity`: in production keep it
offline or in your KMS, not on the host.

Point-in-time recovery: Postgres archives every WAL segment to S3 through WAL-G (`archive_timeout` 60 s, client-side libsodium
encryption with `secrets/walg_libsodium_key`, which the database host holds, so keep an offline copy), and `walg-basebackup` takes a
full base backup daily and keeps 7. `sh scripts/restore_pitr_drill.sh` SIGKILLs the source mid-write, restores the latest state from
S3 alone into a fresh container, then restores to an exact timestamp. A restore must start Postgres with `max_connections` at
least the primary's (200), or recovery aborts. `TPWalArchiveFailing`/`TPWalArchiveStale` alert on the archiver.

**Measured on the reference machine (12 CPU / 16 GB, 2026-10-29):**

| Drill | Result |
|---|---|
| WAL-G crash restore (latest) | **RPO 26.4 s** (26 of 139 heartbeat rows lost; bounded by `archive_timeout`; spec 15 min), **RTO 13.8 s** |
| WAL-G point-in-time restore | exact to the timestamp (last row 0.5 s before T, none after), **RTO 24.8 s** |
| pg_dump restore drill | 51 tables / 22,617 rows hash-identical, at migration head, **RTO 13.4 s** (spec 4 h) |

These are small databases; RTO grows with data size and is dominated by WAL replay and the base-backup download.

**Security exceptions.** `Security/exceptions/register.json` lists every open HIGH/CRITICAL image finding: none has a released fix,
each has a reachability analysis, a mitigation and a review date, and CI fails on any finding that is fixable or not listed
(`build_security_exceptions.py --verify`). As of 2026-11-07 (Trivy 0.64.1, images `r2-t1`) that is 67 entries, all due for review by
2026-12-07: **1 CRITICAL** (libxml2 CVE-2026-6653 in the postgres image; not reachable, since no SQL XML functions are used), 64 HIGH in
Debian base packages (util-linux, ncurses, perl, systemd libraries, libexpat1, libsqlite3, zlib1g, pgvector's IVFFlat build, go-jose v3 in
Caddy) and 2 false positives (WAL-G built from source; a webpack-dev-middleware advisory matched to zlib1g). The edge, backup and egress
images have none. The libexpat, libsqlite3 and zlib entries carry the evidence behind "not reachable" and, for zlib, the limit of that
evidence. The product owner signed this set off on 2026-11-07 (answer relayed through the supervisor session, recorded verbatim in
`Security/exceptions/acceptance.json`; the signed sha256 binds `approval.accepted_by` to the exact set). One finding is NOT accepted
because it has a fix: golang.org/x/net CVE-2026-78661 in the Caddy build of the web image (fix 0.62.0; the rebuild is open).

**Wazuh agent and active response.** The `siem` profile also runs a real Wazuh agent (`wazuh-agent`, `deploy/prod/wazuh/agent/`: Debian plus the
signature-verified official package, key fingerprint pinned in the Dockerfile) enrolled to `wazuh-manager`, with TriagePilot's `isolate-host`
active-response script installed at `/var/ossec/active-response/bin/isolate-host`. `NET_ADMIN` is granted to that one container only (the script
drives iptables: it keeps loopback, the manager on 1514/1515 and DNS, drops the rest, and `delete` restores the firewall exactly). The one-shot
`wazuh-setup` (`deploy/prod/wazuh/setup.py`, idempotent) merges the `isolate-host` `<command>` into the manager's `ossec.conf` (checked with the manager's own
`-t` parsers before the restart), turns on the agent enrollment password (`wazuh_authd_password`; it was off, so any container on the backend network could
register an agent), and creates the Wazuh API user `tp-ar` (`wazuh_ar_password`) bound to a role that allows `active-response:command` on agents and
nothing else: it cannot read agents, rules, users or the configuration and cannot restart the manager (checked on every run). Live proof: as `tp-ar`,
`PUT /active-response` with `!isolate-host` on agent 001 isolates the agent's network and the agent stays connected to the manager.

**PDF renderer.** `pdf-renderer` is WeasyPrint 70 behind a small HTTP service (`deploy/prod/pdf/`; there is no browser engine, so no Chromium
dependency tree to patch: the image is 325 MB against 2.29 GB before, and Trivy went from 1 CRITICAL + 255 HIGH to 0 CRITICAL + 53 HIGH, all
Debian base packages with no upstream fix). It sits on its own internal network shared only with the API: no internet, no database, non-root,
read-only root, `cap_drop ALL`, `no-new-privileges`, 1.5 CPU / 1 GB / 128 pids. Every render runs in a forked, killable child of the warm
service process (wall-clock deadline, CPU rlimit, no inherited sockets, stderr discarded) and the document can load nothing: only `data:` URIs
resolve (probes against a canary server, the API, the internet, cloud metadata and `file:///etc/passwd` are all refused and the canary
receives zero requests; `deploy/prod/pdf/pdf_check.py`). Contract for the API: `POST http://pdf-renderer:3000/convert/html` with basic auth
(`tp-api` / `secrets/pdf_renderer_password`, exposed to the API as `TP_PDF_RENDERER_URL`, `TP_PDF_RENDERER_USER`, `TP_PDF_RENDERER_PASSWORD`),
a multipart body with the print HTML as `files=index.html`; the answer is `200 application/pdf`, or 4xx/5xx with a text error and an
`X-Request-Id` that identifies the request in the service's JSON log. `GET /health` reports the engine and version. Live proof
(`scripts/live_proofs/pdf_live.py`): an incident report on a case built from real replayed alerts exports as an 11-page PDF whose text carries the
case id and the alert titles; the executive and SOC-metrics reports export as 3 pages each (about 2 s; the incident report takes about 12 s,
inside the API's 30 s `TP_PDF_TIMEOUT_S` budget). The Helm chart ships the same service (`pdfRenderer` values, NetworkPolicy: ingress from the
API pods only, no egress).

**Observability** (loopback only): Grafana `http://127.0.0.1:3300` (user `admin`, password in `secrets/grafana_admin_password`;
dashboards: API RED per route and SLOs, pipeline/queues/connectors/audit sink, AI model latency and cost, Postgres and backups),
Prometheus `:9095`, Alertmanager `:9094`, MailHog `:8026`, MinIO console `:9002`. The API exports OTLP to the collector, and
Prometheus scrapes `/metrics` with the bearer token in `secrets/metrics_token`.

**Scaling.** Run one uvicorn worker per API container and scale replicas (`up -d --scale api=3`; Caddy spreads requests and
Prometheus scrapes each replica). Ingest throughput scales with the intake workers (`--scale intake-worker=N`, or
`TP_INTAKE_CONSUMERS`); the API only stores and enqueues. Postgres is the shared bottleneck: give it the CPU, or use a managed
instance. Heavy profiles are optional, because real Elastic/Wazuh live outside the stack. Kubernetes:
`helm install tp deploy/helm/triagepilot -f my-values.yaml` with an `existingSecret` (keys in `values.yaml`), managed
Postgres/Redis/Kafka, an ingress controller, and a ReadWriteMany storage class for `dataVolume` (raw payloads written by the API
and read by the `intake-worker` pods; or point `dataVolume.existingClaim` at one). The chart mirrors the compose isolation with NetworkPolicies: the worker may talk only
to the API and the gateway, and the gateway only to public 443.

**Go-live checklist** (only you can provide these):

- [ ] Domain and DNS, plus a TLS certificate (or reachable ports 80/443 for ACME)
- [ ] Hosting target: a VM with Docker, or a Kubernetes cluster with managed Postgres 16 (pgvector) and Redis
- [ ] Production IdP: OIDC issuer, client id and secret, a group-to-role/tenant mapping, and the redirect URI registered
- [ ] SMTP relay (and Slack/webhook/pager destinations for notifications and Alertmanager)
- [ ] S3 bucket(s) for audit (object lock), exports and backups, with least-privilege keys; somewhere offline for the backup key
- [ ] Real Wazuh and Elastic URLs and read-only credentials; an EDR/SOAR vendor and its API scopes for response actions
- [ ] Secrets in your KMS or secret manager (`TP_SECRETS_PROVIDER=kms`), and a rotation schedule (`scripts/rotate_secrets_key.py`)
- [ ] Model provider keys, if hosted AI is wanted (entered per tenant in the console)
- [ ] Penetration test by an external vendor, and sign-off on the release-gate report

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
| 4 | Production readiness: OIDC/SCIM, prod profile and observability, live Wazuh/Elastic connectors, SOAR webhook actions, notifications, external audit sink, server-side PDF, Sigma rules, Elasticsearch search adapter, Kafka/Redpanda intake, retention/export/metering, customer portal | Done (migrations 0014-0038): async intake with batched consumers, deferred incident refresh, deferred audit chain, overload admission control, first-run tenant bootstrap; load gate passed at 35 events/s with 70 events/s bursts on a 6-core reference machine (twice, then confirmed on the release code) |
| M4 | Release gates: tenant isolation, approval bypass, prompt injection, citation validity, load-tested SLOs | Done: isolation, RLS, approvals, secrets and injection suites 353 passed on Postgres; red team 0 obeyed; load gate passed (see Status); AI quality gate met through the advisory policy (score recall below target) |

**Performance** (`scripts/bench.py`, seeded dev data, p95): every read endpoint 9–22 ms; investigation kickoff
121 ms on SQLite and about 220 ms on Postgres (SLO 300 ms). Investigations run on a bounded, per-tenant fair run
queue (`TP_MAX_CONCURRENT_RUNS`, default 8), so the request path only enqueues. SOC metrics read 15-minute rollups
that a background flusher keeps current (a write only appends a dirty-bucket mark; a read computes unflushed buckets live, so no request ever waits on a rollup lock): at 100k alerts a 92-day window takes 113 ms against 3.1 s for a full recount, and the
results are identical (`scripts/rebuild_rollups.py --verify`). Only one API process runs the report scheduler at a
time (a database lease).

Known limits today: the synchronous ingest path tops out at about 25 events/s per API worker per tenant (the asynchronous intake, `TP_INGEST_MODE=async`, is the way past it: the prod-stack load gate passes at 35 events/s with 70 events/s bursts on a 6-core machine, see Sizing for more; with the async intake incidents are recomputed off the ingest turn, so an alert can be linked but not yet in an incident for up to 8 s: `TP_INCIDENT_REFRESH=inline` restores same-turn incidents at the price of throughput; routine alerts with no ATT&CK technique and priority at most medium are grouped into incidents of at most 50 alerts (`TP_CORRELATION_SIZE_CAP`), alerts with a technique or at high priority or above up to 1000); production Sigma rules are validated, fixture-tested and promoted but do not yet run against live
ingest; the opt-in live tests
(Elasticsearch/OpenSearch, Redpanda, MinIO, real Wazuh) don't run in CI; Anthropic and Mistral are supported but not live-verified (not required for this release).

Optional backends (all off by default, the laptop runs without them): `TP_SEARCH_BACKEND=elasticsearch` mirrors alert and
event text into Elasticsearch 7.9+/8 (OpenSearch works, with the database answering terms that contain `*`, `?` or a
backslash); the database stays the source of truth, a down cluster falls back to it, and
`python -m triagepilot_api.detection.search_index reindex` rebuilds the index. `TP_QUEUE_BACKEND=kafka` with `TP_KAFKA_BOOTSTRAP`
puts the intake queue on Redpanda or Apache Kafka (keyed by tenant, at-least-once, a dead-letter topic, SASL/TLS settings).
An explicitly chosen backend never falls back silently.

Deferred: billing, Kubernetes beyond the shipped Helm chart.

## Documentation

- API: OpenAPI at `http://localhost:8000/docs` when the API is running
- [Shared schemas](Backend/schemas/triagepilot_schemas/models.py) and [fixtures](Backend/schemas/fixtures)
- [Full product specification](TriagePilot_AI_Full_Project_Specification.docx)

## Security notes

- No secrets are committed. `.env` is git-ignored, and `scripts/dev.py` generates local secrets on first run.
- Report vulnerabilities privately to the repository owner, not in public issues.
- Compliance mappings (NIST CSF 2.0, SP 800-61r3, OWASP LLM Top 10, OCSF) are design references, not certifications.
- The audit log is hash-chained per tenant, but the chain is written off the request path: an event is hash-covered about 1-2 s after it commits (alerted if it takes longer), not at its own commit. In that window it is append-only for the application role but a database owner could alter it undetected; the external audit sink ships only chained events and is the control that holds against an owner. For high-assurance deployments configure the sink and page on `TPAuditChainLagging` / `TPAuditChainStalled`; the newest 1-2 s of events are not hash-covered until chained.

## License

Proprietary. All rights reserved.
