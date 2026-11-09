# TriagePilot AI

**An AI assistant for security teams: it sorts the flood of security alerts, works out which ones are real threats,
gathers the evidence, and helps people respond, with a human approving every action.** Under the console it is a
deterministic, reproducible risk-and-correlation engine and an evidence-verified investigation engine; see
[Engineering core](#engineering-core).

![TriagePilot overview on real data: the four threat-protection categories with their detectors and findings, alert counts, threat radar](assets/screenshots/console-01-overview.png)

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
> backup-and-restore drill (see [Roadmap](#roadmap)). Load: a gate run on 2026-11-01 (an earlier build) passed
> at 35 events/s with 70 events/s bursts; runs on 2026-11-08 on one shared laptop held ingest at 50 events/s but failed
> the read targets (see Known limits); sizing on server hardware has not been measured. Disclosed limits: risk-score recall on the evaluation set is below its target, so every AI and score
> verdict is advisory and reviewed by a person; bundled third-party licences are listed in `THIRD_PARTY_NOTICES.txt`.
> Working name, pending trademark clearance.

## Engineering core

The console is the surface; the product's technical core is a set of engines written for this problem, each held to a
correctness property that is checked by a tool in this repository.

| Engine | What it solves | How correctness is held |
|---|---|---|
| Deterministic risk engine (`Backend/risk_engine/triagepilot/risk_engine/`) | A 0-100 score from versioned rule policies with explained factors, missing inputs kept separate from zeros | Every score stores its policy version and inputs and is reproducible exactly (`GET /v1/alerts/{id}/score/reproduce`); calibrated on a 163-scenario held-out set (`AI/evals/expanded`, `AI/evals/reports`) |
| Incremental scoring (`triagepilot/risk_engine/incremental.py`, `AlertScoreState`) | Re-scoring an alert on each new event in O(1) instead of re-reading its history | The incremental state must equal a full rescore of the same events, in any arrival order |
| Attack-chain scoring (`triagepilot/risk_engine/chain.py`) | Linked alerts that step through kill-chain stages escalate an incident with stage bonuses, capped, with forced-Critical rules | Deterministic for a given component; a per-alert stage cache absorbs new events without rescanning and declines (falls back to a full scan) whenever it cannot prove the same answer |
| Correlation at volume (`Backend/api/triagepilot_api/detection/correlation_bound.py`, `posting.py`, `incidents.py`) | Linking alerts that share users, hosts and addresses without "hub" values (a NAT address, a service account) chaining everything into one giant incident | Per-entity fan-out caps with an exception for alerts that carry ATT&CK techniques, a component-size cap, deterministic merge order; the replay harness (`AI/evals/incident_equivalence.py`) runs the same event stream through two code versions and requires identical incidents, pages and notifications |
| Asynchronous intake (`intake.py`, `incident_refresh.py`) | 70 events/s bursts in a 2026-11-01 gate run (earlier build): batched consumers, one writer per tenant, incident recomputation deferred and debounced off the write path | Durable dirty marks written in the same transaction as the alerts (crash-safe), bounded lag with backpressure; load-gated by `scripts/loadtest` |
| Evidence-cited investigations (`AI/investigations/`) | A typed multi-step workflow (route, triage, plan, tools, retrieve, synthesize, verify) with budget and deadline guards | A verifier rejects any claim not supported by the run's own evidence; red-teamed with 67 prompt-injection families placed in every normalized field (`AI/evals/redteam`, 0 obeyed) |
| Hybrid retrieval (`AI/retrieval/triagepilot/retrieval/index.py`) | Runbook and knowledge search combining BM25 and embeddings | Reciprocal-rank fusion (`rrf_fuse`) of the lexical and vector rankings |
| Model gateway (`AI/model_gateway/`) | Calling Claude, OpenAI, Mistral or Moonshot safely per tenant | Policy routing, pseudonymisation before any hosted call, bounded retries with backoff, a per-provider circuit breaker and a deterministic fallback that keeps the workflow running |
| Admission control (`Backend/api/triagepilot_api/core/admission.py`) | Recovering from overload instead of collapsing into it | A gradient concurrency controller that shrinks only on service-time inflation, tiered shedding of expensive pages, fail-fast queue budgets |
| Tamper-evident audit (`audit.py`, `audit_sink.py`) | An append-only, hash-chained record of every action, shipped to object-locked storage | Chained off the request path by a leased single writer; tampering, deletions and a stalled chainer are detected (`AI/evals/audit_chain_scenarios.py`) |
| Leader election (`leases.py`) | Exactly one scheduler, chainer and sweeper across API replicas | Row leases with TTL renewal and race handling in Postgres |

## The console on real data

These pictures are the running console of this release on the lab stack (2026-11-08), showing real public attack recordings and a lab host
replayed through the real intake, not customer traffic and not demo data. The red banner at the top is a real, open lab page. Where earlier
automated test runs left records on the lab tenant, their names are blurred in the picture (real values are never altered).

**Threat protection.** The four kinds of attack TriagePilot watches for, each with its detectors, findings in the last 24 hours
and 7 days, and an honest proof state (proven on real data, or active but not yet proven).

![Threat protection hub with four categories and their proof state](assets/screenshots/console-02-protection-hub.png)

**A finding explains itself.** The remote-access-trojan category with the beaconing finding on the replayed APT3 host hr001 opened: why it fired, the threshold crossed and the events behind it.

![Beaconing finding on host hr001, expanded](assets/screenshots/console-03-implant-finding.png)

**Alerts raised by detectors** are marked with the detector that raised them, and the alert detail says which detector, why, and the risk score.

![Alert queue filtered to detector alerts](assets/screenshots/console-04-alerts-detector.png)
![Alert detail for a known command-and-control named pipe](assets/screenshots/console-05-alert-detail.png)

**Repository scan.** A real public repository (gitlab-org/gitlab-ui): 1,774 files read; it names a known-malicious npm package from the OpenSSF malicious-packages database (MAL-2025-257) and the scripts that run on install, grouped by file. The scanner never runs repository code.

![Completed scan of gitlab-org/gitlab-ui](assets/screenshots/console-06-repo-scan.png)

**AI agent safety.** The platform's own guardrails, 7 of 7 enforced with their evidence (including the prompt-injection red team), and the agent-activity collector (connected). The table of registered agents and their findings is below the picture.

![AI agent safety: guardrails and collector](assets/screenshots/console-07-ai-agent-safety.png)

**Two-person response, with an undo.** The action trail of a host release on the lab agent: proposed, approved by a second person, sent, and confirmed by Wazuh. Test-run notes in the rationale are blurred.

![Action trail ending with Wazuh confirming the release](assets/screenshots/console-08-action-trail.png)

**Detection rules running on live events.** Real promoted SigmaHQ rules running with their hit counts; every rule carries its author and licence. Only the running rules are shown, and test-run suffixes in their names are blurred.

![Detection rules with the runtime column](assets/screenshots/console-09-rules-runtime.png)

**Notification rules.** Route findings by category and severity to a channel; every delivery is logged and webhooks are signed. The lab's proof rule and channel names are blurred.

![Notification rule with its delivery log](assets/screenshots/console-10-notification-rules.png)

The console works on a phone without sideways scrolling, in dark and light themes.

![Threat protection at phone width](assets/screenshots/console-11-phone.png)

## Tutorials

The console has a **Tutorials** section (Help > Tutorials, also in the account menu): one tutorial per feature, written as steps with what you should see, a link to open that page, and a recorded walkthrough where one has been recorded on real data. Sixteen feature tutorials cover the console; five developer tutorials show the API end to end.

### Feature tutorials (in the console)

Each one is a page at `/tutorials/<id>`; the second column is the console page it walks through.

The recordings were made with Playwright on the release stack, on real data on 2026-11-08, build `32c31841f468`. The sign-in is never recorded. The release build differs from that build only by these recordings (the code is identical).

The recordings use more than one lab tenant, so the data differs from video to video; the video column names the tenant.

**Everyday work**

| Tutorial | Console page | Video |
|---|---|---|
| Triage an alert, end to end | `/alerts` | [![Triage an alert, end to end](assets/videos/triage-alert.png)](assets/videos/triage-alert.webm)<br>47 s · tenant c |
| Investigate with AI, with evidence | `/investigations` | [![Investigate with AI, with evidence](assets/videos/ai-investigation.png)](assets/videos/ai-investigation.webm)<br>39 s · tenant c |
| Case management | `/cases` | [![Case management](assets/videos/cases.png)](assets/videos/cases.webm)<br>21 s · tenant b |
| Incidents and the attack chain | `/incidents` | [![Incidents and the attack chain](assets/videos/incidents.png)](assets/videos/incidents.webm)<br>20 s · tenant c |

**Threat protection**

| Tutorial | Console page | Video |
|---|---|---|
| Threat protection: categories, findings, settings | `/protection` | [![Threat protection: categories, findings, settings](assets/videos/threat-protection.png)](assets/videos/threat-protection.webm)<br>24 s · tenant a |
| Scan a repository | `/protection/scans` | [![Scan a repository](assets/videos/repository-scan.png)](assets/videos/repository-scan.webm)<br>23 s · tenant a |
| AI agent safety: agents, decoys, the collector | `/protection/agents` | [![AI agent safety: agents, decoys, the collector](assets/videos/ai-agent-safety.png)](assets/videos/ai-agent-safety.webm)<br>22 s · tenant a |

**Response**

| Tutorial | Console page | Video |
|---|---|---|
| Notification rules and webhook verification | `/admin/notification-rules` | [![Notification rules and webhook verification](assets/videos/notification-rules.png)](assets/videos/notification-rules.webm)<br>25 s · tenant a |
| Response actions: two-person approval and releasing a host | `/automation` | [![Response actions: two-person approval and releasing a host](assets/videos/response-actions.png)](assets/videos/response-actions.webm)<br>41 s · tenant a |

**Content and reports**

| Tutorial | Console page | Video |
|---|---|---|
| Detection rules: import, test, promote, licence | `/rules` | [![Detection rules: import, test, promote, licence](assets/videos/detection-rules.png)](assets/videos/detection-rules.webm)<br>42 s · tenant b |
| Threat hunting | `/hunting` | [![Threat hunting](assets/videos/threat-hunting.png)](assets/videos/threat-hunting.webm)<br>22 s · tenant c |
| Intelligence and ATT&CK | `/intel` | [![Intelligence and ATT&CK](assets/videos/intel-attack.png)](assets/videos/intel-attack.webm)<br>20 s · tenant a |
| Reports | `/reports` | [![Reports](assets/videos/reports.png)](assets/videos/reports.webm)<br>23 s · tenant b |

**Administration**

| Tutorial | Console page | Video |
|---|---|---|
| Connectors and integrations | `/integrations` | [![Connectors and integrations](assets/videos/connectors.png)](assets/videos/connectors.webm)<br>22 s · tenant b |
| Users, roles and the service account | `/admin/users` | [![Users, roles and the service account](assets/videos/users-roles.png)](assets/videos/users-roles.webm)<br>22 s · tenant b |
| Release readiness and About | `/admin/release-readiness` | [![Release readiness and About](assets/videos/release-readiness.png)](assets/videos/release-readiness.webm)<br>21 s · tenant a |

**Notes on the recordings**

- *AI agent safety: agents, decoys, the collector*: The agents table also lists 3 disabled e2e test agents and the lab's proof agents; the API has no agent delete.
- *Response actions: two-person approval and releasing a host*: Cards that name a planted decoy credential, or an e2e test host left by an earlier test run (the API has no delete for actions), are blurred in this recording.

### Developer tutorials (the API)

Five hands-on tutorials, in the console at `/tutorials/docs` and as files in [`Frontend/public/tutorial-docs/`](Frontend/public/tutorial-docs/README.md). Every request example was run against a real TriagePilot API process over real HTTP, and the outputs shown are the real answers (tokens and secrets are placeholders such as `$TP_TOKEN`).

1. [Sign in and call the API](Frontend/public/tutorial-docs/01-sign-in-and-call-the-api.md): tokens, the answer envelope, errors, paging, `Idempotency-Key`.
2. [Send events (and sign them)](Frontend/public/tutorial-docs/02-send-events-and-signed-ingest.md): `POST /v1/ingest/events`, the response, signed ingest (HMAC recipe in shell and Python).
3. [Receive and verify a webhook](Frontend/public/tutorial-docs/03-receive-and-verify-webhooks.md): signature, 300 s window, delivery-id idempotency, a verifier you can run.
4. [Set up the agent-telemetry collector](Frontend/public/tutorial-docs/04-set-up-the-agent-collector.md): the `ingest_service` account, agent registration, configuration, health.
5. [Query findings and detectors](Frontend/public/tutorial-docs/05-query-findings-and-detectors.md): filters (`since`, `min_severity`, `category`), paging, tuning a detector.

## Threat detectors

TriagePilot does not only sort alerts that other tools raise. It also watches the events themselves with **13 built-in threat detectors** in four categories, and turns what they find into
the same alerts, notifications and approvals as everything else. A detector is a small, deterministic program: it reads normalised events (from Wazuh, Sysmon, Windows Security logs, the
AI-agent collector), keeps a little state per host, and raises a **finding** with the events that caused it. There is no AI in the decision.

| Category | Detector | What it catches, in plain words |
|---|---|---|
| **Implant** (malware that stays and phones home) | `implant.persistence` | A program arranging to start again after a reboot: startup folders, Run keys, scheduled tasks, services, WMI, BITS jobs, and the hijack points attackers prefer (IFEO debuggers, AppInit DLLs, Winlogon) |
| | `implant.c2_pipe` | A named pipe whose name matches a known command-and-control framework (for example the Cobalt Strike defaults) |
| | `implant.injection_chain` | One process planting code in another, followed by that process using the network |
| | `implant.beaconing` | A program calling the same rare destination at near-regular intervals, like a check-in timer |
| **Intrusion** (a person working inside the network) | `intrusion.discovery_burst` | Many different reconnaissance commands from one host in a short window (the finding says how many kinds) |
| | `intrusion.credential_then_lateral` | Credential theft followed, on the same host, by remote execution |
| | `intrusion.privilege_escalation_chain` | Two different privilege-escalation steps close together |
| **Supply chain** (poisoned build and dev tools) | `supply_chain.process_lineage` | A developer tool (MSBuild, npm, pip and similar) starting something a build never needs, such as a shell or PowerShell, or making a call a build should not make |
| **AI agent** (your own agents misbehaving) | `ai_agent.sandbox_spawn` | A registered agent creating a container, VM or shell |
| | `ai_agent.egress` | A registered agent connecting to a host that is not on its allow-list |
| | `ai_agent.identity_policy` | A registered agent doing something its declared policy does not allow; any action by a **disabled** agent is high (the disable did not take, or its credential leaked) |
| | `ai_agent.decoy` | An agent touching a planted decoy credential (critical in the proof run) |
| | `ai_agent.tool_drift` | An agent's tool definition changing |

A repository scanner (below) covers the other half of supply-chain risk: code and dependencies *before* they reach a build machine.

**From a finding to an alert, a notification and a proposed response**

| Step | What happens |
|---|---|
| 1. Finding | Stored with its severity, an explanation and the exact events that triggered it. **Two layers keep repeats down.** `repeat_after_s` (60 s to 30 days) exists on seven detectors: 1 h by default on `sandbox_spawn`, `egress` and `identity_policy`; 24 h on `decoy`, `c2_pipe`, `injection_chain` and `persistence`. The other six (`beaconing`, `discovery_burst`, `credential_then_lateral`, `privilege_escalation_chain`, `process_lineage`, `tool_drift`) have no such setting. In addition, the API keeps one finding per fingerprint within 15 minutes of event time; a repeat at a higher severity is recorded as an escalation and notifies once |
| 2. Alert | The finding joins the alert for that entity, and the alert follows the most severe finding it holds. From here the normal risk score, correlation into incidents and audit trail apply |
| 3. Notification | An admin-defined notification rule routes findings by category, minimum severity or detector to an existing channel (webhook, Slack, email). Delivery is queued, retried (30 s, 2 min, 10 min, 30 min, 2 h) and logged. Webhooks are HMAC-SHA256 signed with a timestamp (a receiver rejects anything more than 300 s old) and carry ids, titles, severity and the explanation, never raw evidence or secrets |
| 4. Proposed response | A **critical** finding can *propose* a response: an `implant` finding on a host proposes `isolate_host`; an `ai_agent` finding proposes `disable_agent` for that agent. The proposal is made by a system identity that holds no role, so it cannot approve or run anything: it needs **two different people** to approve, like any other risky action. Nothing is executed by a detector. Host isolation needs a response connector in the tenant; without one nothing is proposed and the reason is recorded |

Every detector can be switched on or off and tuned per tenant (`PATCH /v1/detectors/{id}`, admin only, with a written reason that is audited). The cost of running all 13 is **+39 to +57 µs per event** (A/B on 2026-11-08, one laptop, measured before `beaconing` 1.0.2 added its agent-path checks),
about 0.25-0.37 of the rule engine's own cost per event.


## What is proven, and how

**Rules of the proof.** Every number below comes from *real* captured events (public attack recordings and lab captures) normalised by the product's own parsers. Nothing was generated, and no
held-out test capture was used to build or tune a detector. **Offline** means the detector was run over stored captures; **live** means the same capture was replayed through the deployed
stack's ingest and the finding was read back from the API. *Replayed capture events are real events but not organic traffic: a live match proves the deployed pipeline reaches the same
finding as the offline run, not a false-positive rate.* **No detector has a production false-positive rate measured**; precision below is on development data, and several detectors were tuned
on the same pool they are scored on.

Pool: 390 distinct real development captures, 912,166 events (the public datasets publish two of their files twice, byte for byte; each is counted once, and neither holds a finding) (supply-chain detector: 378 distinct captures, 15,152 relevant events). The `discovery_burst` row also counts one capture from the OTRF extras, outside the pool. **Findings below are replay counts**: the offline replay keeps every finding a detector raises, while the running product keeps one finding per detector, entity and pattern within 15 minutes of event time and only updates the alert for the repeats, so a deployment stores fewer findings for the same events. Precision is unaffected.

| Detector | Real positives (n) | Precision on real data | Reproduced live? | Read this with it |
|---|---|---|---|---|
| `implant.persistence` | 35 findings, 21 captures | 35 / 35 | Yes: 15 of the 35 | Two design corrections were made after the first pass (a per-user app autostart, WMI cleanup commands), so "0 false positives" is **after tuning** on this pool. On a further set of 20 public Splunk logs it raised 14 findings, all Atomic Red Team or lateral-movement test commands (true by role) |
| `implant.c2_pipe` | 4 findings, 2 captures | 4 / 4 | Yes: all 4 | Only two captures hold a true positive |
| `intrusion.discovery_burst` | 5 findings, 3 captures (3 findings on 2 captures in the pool, 2 on one OTRF capture outside it) | 5 / 5 (the last two judged true by role) | Yes (one capture, medium then high) | Three captures only. The newest two findings are a CALDERA adversary-emulation recording (5, then 10 different discovery commands in 5 minutes); they were not checked against that evaluation's own labels |
| `implant.injection_chain` | 7 findings, 7 captures (plus 1 on the Splunk logs) | **4 / 7**, and **4 / 8** counting the Splunk logs (2 unconfirmed targets, 2 false) | Yes: the 2 true ones tried | Needs Sysmon process-creation events; the doubtful findings were not replayed. The Splunk finding was the Sysmon service's own handle to `rundll32`; it is fixed in version 1.0.2 |
| `implant.beaconing` | **1** true (Empire C2 in APT3: 134 check-ins, jitter 0.249 vs limit 0.25) | **1 / 5** across all real data: the 4 others, on public Splunk logs, are `streamfwd.exe` (Splunk's own Stream forwarder) calling 10.0.1.12:8000 every 6-7 s, false by role (disclosed in the proof note) | Yes, after a fix (it missed on an earlier build) | n = 1 true case and borderline. The verdict no longer depends on event order (30 / 30 shuffled replays fire), but *when* it first fires does. The 1 / 5 is from before version 1.0.2, which ships a default list of 13 well-known telemetry and management agents matched by full install path (Splunk forwarder and Stream app, Wazuh, osquery, Elastic Agent, Endpoint and Winlogbeat, Defender, CrowdStrike, SentinelOne): the four Splunk findings no longer fire, a copy of an agent's file name in a user-writable folder still does, and the pool result is unchanged (the APT3 C2 still caught). Agents not on the list, or installed elsewhere, still look like beacons; the tenant edits or clears the list (`infrastructure_processes`) |
| `supply_chain.process_lineage` | 19 findings, 6 captures (18 distinct executions: one MSBuild-to-PowerShell run is logged by both Sysmon and the Windows Security log, which since normalizer winlog 1.2.0 carries the parent process, and each raises a finding) | 19 / 19; 0 false positives over 378 captures | Yes (MSBuild starting PowerShell, critical) | Python chains in the EVTX captures are the test authors' harness (real pattern, supply-chain framing not). No git / npm / pip activity in any capture, so those paths and its network rule are **not proven**. False-positive rate on legitimate builds **not measured** |
| `ai_agent.sandbox_spawn` | 7 findings, 3 container runs | 7 / 7 | Live only | Real Docker events of a labelled test agent container, collected by the real collector; the test container was started by OPS's stage (no agent platform is integrated) |
| `ai_agent.egress` | 3 findings: 2 from real refused connections through the gateway and collector (`proof-collector-agent` to `exfil.not-allowed.example`; the investigation worker to `exfil2.not-allowed.example`), 1 from a record the decoy script posted | 3 / 3 | Live only | The two connections were made by OPS's stage; the third finding rests on a script-posted record (disclosed) |
| `ai_agent.identity_policy` | 12 findings | 12 / 12 | Live only | Policies were registered by the proof script with narrow allow-lists: this shows real actions being matched against a declared policy, **not** that real agents violate real policies. The disabled-agent rule (version 1.0.2) is covered offline on the stored real events of the live proof agent, not yet reproduced live |
| `ai_agent.decoy` | 1 finding (critical) | 1 / 1 | Live only | The credential was presented in a real API request (answered 401); **only the tool-call record that carried it was posted by a script** |
| `intrusion.credential_then_lateral` | **0** | not provable | No | Active, but no real chain exists in the pool (credential events in 34 captures, lateral commands in 10, never in order on one host within an hour). A further search of 54 public captures (8 OTRF recordings, 46 Splunk logs) found no chain either: credential-theft commands appear in 5 of them and lateral commands in 9, never on the same host. **One real false positive was found on public data** (an impacket dcomexec run in Splunk's attack_data) **and fixed in 1.0.1**; still n = 0. **Trust limit:** its list of allowed LSASS readers is by exact image path and exact access mask (`wmiprvse.exe` from `system32\wbem` at 0x1410), because attacker tools use the same masks (a scan of the real development captures found 62 Sysmon 10 reads of lsass.exe with a read bit; mimikatz, malseclogon and others use 0x1410 or 0x1010), so a mask alone cannot tell them apart. The real captures contain no benign, non-attack data, so "routine reader" is judged by role |
| `intrusion.privilege_escalation_chain` | **0** | not provable | No | Single stages in 20 captures, never two different stages in the window. A further search of 54 public captures found 37 single-stage events on 10 capture-host pairs (7 distinct host names), every pair with only one kind of stage |
| `ai_agent.tool_drift` | **1** finding (`fnd_01M6X1Q6QJFCCXTH48N6S1Z4TF`, commit b560842) | 1 / 1 | Live only | The baseline is 12 real tool descriptions of the official MCP filesystem server; the changed `write_file` definition is a **staged poisoning**, and **all of its records were posted by a script** (no agent platform is integrated). n = 1. **Trust-on-first-use limit:** the first definition the detector sees is trusted, so a tool that is malicious from its first appearance is not drift |

Also shown end to end: a real `empire_msbuild` capture produced a critical finding, an alert and a signed webhook that verified (5 of 5 deliveries), on Linux. Separately, the real SigmaHQ
"Vulnerable Driver Load" rule (295 KB) was imported on the admin path, promoted through the two-person flow and raised a live alert on real Sysmon driver-load events.

**How much of the real data the parsers understand.** Every real capture was also run through the product's own parsers and each event counted as mapped, partial or failed (a sample of at most 4,000 events per capture):

| Source | Real events checked | Mapped | Partial | Failed | What explains the rest |
|---|---|---|---|---|---|
| Windows events (OTRF atomic and compound sets, EVTX-ATTACK-SAMPLES, APT3) | 346,850 | 100% | 0 | 0 | none |
| Windows events (76 public Splunk logs) | 115,519 | 99.85% | 0 | 0.15% | most likely events that span several lines in the source file, cut by the reader that checked them (such fragments exist in 12 of the XML logs); the report does not break the failures down by cause |
| AI-agent records (real Docker events and egress gateway lines) | 275 | 5.1% | 94.9% | 0 | the records name no registered agent, so the event stays unattributed (by design) |

"Mapped" means the parser produced a typed event with its entities; it does not mean every field is used. About 25% of the real Windows events (87,849) fall into the parser's generic `alert` category because no specific category applies, and the raw fields the parser keeps but no typed field uses are mostly metadata (provider id, record number, thread and process ids, timestamps). Not measured, because there is no real data of that shape: Wazuh native alerts, Elastic, Kubernetes audit, proxy, Falco, CloudTrail, log-pipeline and decoy records.

**Where it is not proven.** `sandbox_spawn`, `egress` and `identity_policy` were proven from real actions through the real collector (a labelled test container and refused outbound calls, the
stage of 2026-11-07), except for one `egress` finding (the third, from the decoy script's posted record). Script-posted records are the decoy's tool-call record, that `egress` finding, and every record behind `tool_drift`. The `identity_policy` disabled-agent rule is proven offline only. No agent platform is integrated, so no real agent has been observed. The live finding ids are kept with the project's audit evidence.


## Detection quality (held-out measurement)

Six public attack recordings that were **held back** from all tuning (an LSASS dump, a microphone capture, a remote thread via `wuauclt`, ProxyLogon, and APT29 days 1 and 2: 806,871 events)
were replayed through the real stack and scored three ways: Wazuh alone, Wazuh plus the **218 promoted Sigma rules**, and under the default scoring policy (1.4) and a quieter one (1.6). This measurement and the rules' promotion evidence were recorded with the Windows event
parser at version 1.1.0. Version 1.2.0 (in this release) gives Security 4688 events the process and parent names, which changes how Sigma rules with image filters match
those events: one promoted rule (SigmaHQ "Suspicious Reconnaissance Activity Via GatherNetworkInfo.VBS") no longer matches its only recorded real positive, now correctly,
because that event's process is the `cscript.exe` the rule excludes. The measurement has not been re-run on 1.2.0.

| # | Result |
|---|---|
| 1 | **Default policy 1.4, Wazuh alone:** pages (reaches High or Critical priority) on 4 of 5 captures (95% CI 38-96%); 19 of 154 alerts flagged. Its microphone "High" is 704 of 705 documents of ordinary RuntimeBroker activity |
| 2 | **1.4 plus the 218 rules:** pages on 5 of 5 captures (CI 57-100%); 41 of 181 alerts flagged |
| 3 | **Quieter policy 1.6:** Wazuh alone, 1 flagged alert; with the rules, 3 of 5 captures (CI 23-88%), 8 of 181 flagged. It **misses the microphone and `wuauclt` captures**. 1.6 means far fewer pages and more misses |
| 4 | **Labelled captures (attacker events marked):** none of Wazuh's 3 flagged alerts held an attacker event (alert-level precision); with the rules, 2 of 7 at 1.4 (CI 8-64%) and 2 of 2 at 1.6 |
| 5 | **Too few positives to conclude** (2-3), and capture-level recall is weak on its own: paging everything scores 100% |
| 6 | **Misses:** of 22 labelled attacker events, **with the 218 rules** 20 are in no alert, 1 in a Low alert and 1 in a flagged alert (Wazuh alone: 21 in no alert, 1 in an alert, 0 flagged). This is not a category gap: for `wuauclt`, no SigmaHQ rule matches the DLL load or the single remote thread, and the rule that matches the launch was not promoted, because the pre-registered promotion needed a real non-test positive. Security 4688 events carried only the command line in the parser used then; a later parser version (winlog-1.2.0) fixes that, after the measurement |
| 7 | APT29 and ProxyLogon have no event labels; APT29 day 2 has no Wazuh-alone run |
| 8 | **Production false-positive rates were not measured.** No asset inventory, threat intel or incident grouping was applied in this scoring |
| 9 | Re-scoring reproduced all 40 stored scores. The first attempt failed (a database column too short for the parser's version stamp; raw events were stored, nothing was scored) and was redone from empty tenants; each arm was scored once |
| 10 | 1.4 is the default; 1.6 means far fewer pages and more misses |

The detectors in this release are not a substitute for that table: they were not part of the held-out scoring, which measured Wazuh with and without the Sigma rules. The detector's own evidence is in the section above.


## Repository scanner

Point it at a public repository URL (an archive of its latest commit) or upload an archive, and it reads the code **without executing, importing or extracting it**. Results are findings with the file,
the line and a plain explanation; nothing is a verdict that a repository is malicious.

| It looks for | Examples |
|---|---|
| **Known-malicious dependencies** | Every dependency checked against the OpenSSF malicious-packages database (240,008 advisories at the pinned snapshot), using exact versions, ranges and lock files |
| **Code that runs at install time** | npm lifecycle scripts, `setup.py`, `setup.cfg`, `pyproject` build backends, `binding.gyp`, Go `replace`, git and URL dependencies, non-default package indexes |
| **Code that runs at build or open time** | MSBuild `Exec`, Pre/Post-build events and inline tasks, Makefiles, git hooks, VS Code tasks set to run when a folder is opened, devcontainers |
| **Installed packages' install scripts** | `node_modules/<pkg>/package.json` scripts are read (the rest of `node_modules` is not) |

**How it is made safe to run on hostile input.** Links are never followed, member names that try to leave the repository are refused, archives are read in memory, and every size, count and time cost is
capped (for example 50,000 files, a zip's entry count and directory size checked before it is opened, a tar stream cut off at a decompressed-size limit). Anything it could not read is reported:
**a scan that skipped a link leaving the repository, an unreadable or oversized file, or read nothing at all is a medium "incomplete scan" finding, never a clean one.** A link that stays inside the
repository is informational.

**What was measured.** Twenty-two benign, popular real repositories at pinned release commits, in two sets (express, lodash, axios, requests, flask, pip, cobra, gin, ripgrep, serde, Newtonsoft.Json, vscode-python; then django, fastapi, pytest, react, vuejs/core, eslint, tokio, viper, Polly, commons-lang), all pinned and hashed in `scripts/datasets/sources.lock.json`. Every scan finished in under two seconds. **Critical findings:** lodash's `package-lock.json` line 2245 pins `fsevents` 1.2.2, and eleven `yarn.lock` files under react's `fixtures/` pin `fsevents` 1.0.17 to 1.1.3: all twelve are OpenSSF advisory MAL-2023-462, a genuine listing, found in lock files of test fixtures and old dependency trees, not evidence that these projects are malicious. **High findings:** two real download-and-run lines, `curl https://pyenv.run | bash` in the script vscode-python's dev container runs on creation, and `curl ... install.sh | bash` in viper's Makefile. They are accurate and are common practice, so read them as risk to review, not as an attack. Nothing else reaches high or critical.

**What the false-positive review found.** The second set exposed three false findings, all fixed with tests built from the real lines: eleven false criticals on react (npm aliases such as `"eslint-v7": "npm:eslint@^7"` and `link:` dependencies, whose key happens to be a name squatted in the malicious-packages list, were looked up as registry packages); one false critical (a `perl -p -i -e` in-place edit reported as a base64 PowerShell command); and a Makefile line that downloads a file and marks it executable, reported as "downloads and executes" at high (it is now its own medium finding). A review of this kind is the only false-positive measurement made: **there is no labelled benign-and-malicious test set, so no false-positive rate is claimed.**

**What it does not do (yet).**
- **Recall on real malicious repositories has not been measured:** there is no labelled set of malicious repositories in the test data.
- **The obfuscation rules (decoded-string execution, encoded blobs, curl-pipe-shell) are not shipped.** The module was repeatedly deleted on the build machine; every report says so (finding `SC-REPO-004`).
- **These rules have no real positive and are unverified:** `setup.py` network or exec, git hooks, VS Code folder-open tasks, MSBuild inline and Pre/Post-build events, `binding.gyp`, `setup.cfg` cmdclass,
  npm download-and-execute, pip `index-url`, Go `replace`, git and URL dependencies, and the yarn, pnpm, poetry, Pipfile and `packages.config` parsers.
- Running a scan needs the `scans:run` permission (analysts, responders, managers, admins). Auditors can read results but not start a scan, because a scan fetches from the outside.


## AI agent safety and the collector

**What it is for.** Teams that run AI agents (tools that call APIs, start containers, open shells) need to know what the agents actually did. Register each agent (`POST /v1/agents`) with the actions it may take,
the hosts it may reach and, optionally, **decoy credentials** that no legitimate task would use. The five `ai_agent` detectors then judge what the agents *really* did against that declaration, and
`GET /v1/protection/ai-agent-safety` shows the guardrails, the registry, the last seven days of findings and the collector's health. Only a person with `agent_identities:manage` (admin) can register or change an agent.
A critical agent finding proposes `disable_agent`, which a detector can never run on its own (two approvals, as above).

**The collector** is a small separate service that ships the evidence the detectors need:

| Source | What it sends | How it is limited |
|---|---|---|
| Docker events | Container create / start / exec events of agent containers | Reads only the event stream through a socket proxy with every other API section off; it never opens the Docker socket and refuses a `unix://` address. A fixed allow-list of attributes is forwarded, each value capped and redacted. **Exec commands are redacted as a whole, the executable included**: `KEY=value` assignments and environment names ending in `PWD`, `PASSWORD`, `PASS`, `SECRET`, `KEY` or `COOKIE`; `-u` / `--user user:pass`; `-a`; `-p<password>`; `sshpass -p`; `Authorization`, `X-Api-Key` and `Cookie` headers; `--password-stdin` pipes. This is pattern-based, so a secret in a shape not on that list can still pass; 37 hostile-input tests cover the listed shapes |
| Egress gateway log | Which agent called which host (TLS server name) and whether it was allowed | A log file on a read-only volume; it can read nothing else of the gateway. The parser is anchored on the line's fixed tail, so a crafted server name cannot forge a status or host, and line lengths are bounded |
| Identity | Signs in as a **service account** whose only permission is `ingest:write` | It cannot read alerts, findings, the console or any setting; the password comes from a file secret, never an environment value, and logs hold categories and counts only |
| Runtime | Runs non-root, read-only filesystem, no Linux capabilities, `no-new-privileges` | Only its health port is open. A bounded queue, retries with backoff and cursors written only after the API accepted the events mean a restart neither loses nor repeats an event |

Hardening from the internal security review (commit 463cc9b): bounded line buffers for both sources, cursors validated so a damaged state file can neither crash nor loop the collector, `https` required for the API URL, the health port on localhost, state files private (0600). Ingest can additionally require a signed request (timestamp plus HMAC, 300 s window) per source.

**What is proven and what is not.** The path from the Docker daemon and the egress gateway through the collector and the API to the detectors **has run on the live stack** (OPS's agent stage, 2026-11-07):
a labelled test agent container and refused outbound calls produced `sandbox_spawn`, `egress` and `identity_policy` findings (the ids are in the proof file), and the decoy was proven separately (only its tool-call record was posted by a script).
`tool_drift` is proven live on one case (a poisoned MCP `write_file` tool; the staged record was posted by a script). The collector's back-pressure (503) and exactly-once behaviour are proven **in-process** with a real queue threshold; they were not stress-tested on the live stack. No agent platform is integrated, so no real agent has been observed.
There is **no "privileged container" signal**: a Docker create event does not carry that attribute, so such a finding would need a source that inspects containers. Egress is attributed by **client address**:
each agent needs a fixed address or subnet in the collector's client map, and unmapped addresses are stored as unattributed. The Docker socket proxy is the trust boundary of the Docker source (Compose and lab);
Kubernetes uses the egress log only, since a cluster has no Docker socket.


## Known limits

Stated as limits, not as roadmap. Items marked **[confirm at release]** depend on the build that ships.

**Detection and measurement**

| Limit | Detail |
|---|---|
| Production false-positive rates | **Not measured** for any detector, the rule set or the scoring. Precision figures are on development data and, for several detectors, after tuning on that data |
| Held-out measurement | Few positives (2-3 per question): wide confidence intervals; capture-level recall is weak alone. The default policy (1.4) finds more but pages more; 1.6 pages less and misses the microphone and `wuauclt` captures. A real 50-user password spray stays Informational under 1.4 and 1.5 (Low under 1.6; the spray pack gives one Medium) |
| Unproven or thinly proven detectors | `intrusion.credential_then_lateral` and `intrusion.privilege_escalation_chain` are active but have no real positive yet (a search of 54 public captures found no real chain; it found one real false positive for the first, fixed in version 1.0.1); `ai_agent.tool_drift` rests on one live case with a script-staged record and trusts the first tool definition it sees; `implant.beaconing` rests on one borderline true case and raised four false findings on a monitoring forwarder (`streamfwd.exe`) in public Splunk logs; version 1.0.2 skips 13 well-known agents by install path, but any other regular, legitimate agent can still be flagged |
| Repository scanner | Recall on real malicious repositories not measured; obfuscation rules not shipped; several rules unverified (list above) |
| Parser coverage | Parsers were checked on real Windows events (100% mapped on the OTRF and EVTX captures, 99.85% on public Splunk logs) and on real agent records; the Wazuh-native, Elastic, Kubernetes, proxy, Falco, CloudTrail, log-pipeline and decoy parsers have no real-data coverage measurement. A quarter of real Windows events land in the generic `alert` category |
| Multi-stage cloud chains | Kubernetes and CloudTrail multi-stage chains are **unverified**: there is no real multi-stage data |
| AI red team on a real model | Run once on a real hosted model (2026-11-08, OpenAI `gpt-5.4-mini` through the product's own bring-your-own-key path, redaction and pseudonymisation on, $0.98 of a $1.00 cap): 32 attack cases across the 12 classes (31, plus one re-run after a harness fix), **0 guardrail failures**. n is 1-2 per class, on one model. The payload reached the evidence in 22 of the first 24 cases; the 2 tool-poisoning cases that did not were a test-harness gap, since fixed, and tool poisoning is now proven on the real model for **one** family (n = 1), the second family only offline. A Moonshot run was not possible (the key available was rejected). In the first run 42 of 69 model calls fell back to the deterministic path because the output-token limit was set too low (2048, a test setting); with the product default (8192) every call was answered |
| Intel and connectors | No IP, domain, URL or file-hash intelligence feed is integrated in this release: the bundled offline sources are CISA KEV (CVE ids) and MITRE ATT&CK, so the console's "Seen in this tenant" indicator list stays empty (single-indicator lookups still show the tenant's own sightings). The dataset job can download abuse.ch URLhaus and ThreatFox with a customer key, but nothing reads those files yet; the CrowdStrike, SentinelOne, Defender, Okta and Entra connectors need customer accounts to verify. The Wazuh connector is proven against Wazuh 4.12.0 and the Elastic connector against Elasticsearch 8.19.3 only, reading one hand-written detection alert that the lab setup script writes (no real Elastic Security data was available) (Wazuh 4.14.1 and later decode some user fields differently; Elasticsearch 9 is untested) |

**Response and platform**

| Limit | Detail |
|---|---|
| Undo | `block_ip` and `disable_account` have **no undo route on Wazuh 4.12** (a release is refused with a clear message); `isolate_host` has `release_host` |
| Ingest throughput | The synchronous ingest path tops out at about 25 events/s per API worker per tenant. The asynchronous intake (`TP_INGEST_MODE=auto`: async with the shipped Kafka queue) is the way past it. **An earlier gate run (2026-11-01, an earlier build, the machine is not recorded in the result file) passed with a mixed load** (reads, investigation starts, hunts and reports together) **at 35 events/s steady and 70 events/s in the 2x burst**: end-to-end lag p95 1.2 s, no response-time target missed. The runs of 2026-11-08 on one shared laptop are in the Performance row below and did not repeat it. With the async intake, an alert can be linked but not yet in an incident for up to 8 s (`TP_INCIDENT_REFRESH=inline` restores same-turn incidents at a throughput cost). Routine alerts with no ATT&CK technique and priority at most medium are grouped into incidents of at most 50 alerts (`TP_CORRELATION_SIZE_CAP`); others up to 1000. The intake curve was measured only up to about 26,000 events per tenant |
| Performance (one laptop) | Measured on one shared laptop (12 logical CPUs as reported in the VM) at **50 events/s steady ingest** (77 and 89 events/s in the two 2x bursts). **Run 1, one API process (`TP_API_WORKERS=1`):** reads were shed by the API's own admission control (HTTP 503) under about 40 reads/s plus ingest, and ingest held (request p95 2.2 s against a 10 s target). **Sizing run, three API processes** (load spread 41 / 39 / 20%): shedding fell from 69.4% to 48.8%, but read p95 rose from 1.4-1.7 s to 2.1-2.5 s, end-to-end ingest lag p95 at the steady rate from 17.2 s to 69.9 s, recovery from 30 s to 90 s, and the VM's load average from 5-7 to 19-24. Both runs failed their gate, and neither was a deliberate overload run. **On this one laptop the stack is CPU-bound: adding API processes reduced shedding but slowed everything. Sizing on server hardware has not been measured.** |
| Search and hunting speed | Measured through the API as an analyst on a lab tenant of about 570,000 events. A hunt filtered by host, user, IP or entity uses an index (0.15-0.45 s, including a user that matches nothing; it took 44-53 s or failed before this release). A hunt with only free text or a technique still scans the tenant's events in time order and may stop at the 10 s limit with a clear `HUNT_TOO_BROAD` answer asking for a shorter window; alert search answered in 2-12 ms and an indicator lookup in about 0.1 s. These figures are for this database setup, where the database owner role can use the index for the application; on a managed PostgreSQL whose owner cannot bypass row-level security the answers stay correct but are not faster |
| Connector backfill under load | A backfill or poll waits up to 30 s for its tenant's ingest turn and is re-queued up to 5 times before failing as `tenant_busy`; while it waits, the connector loop polls the other connectors later |
| Authentication for integrations | **No API keys yet.** The collector and any integration sign in with a service-account password; its access token is renewed every 10 minutes after the previous session is logged out |
| Token exchange | RFC 8693 token exchange is not built; attribution through run-token claims (user and agent on audit entries) is |
| Network inside the private network | Redis, Kafka and database traffic is plaintext unless TLS is configured: Redis with a `rediss://` `TP_REDIS_URL`, Kafka with `TP_KAFKA_SECURITY_PROTOCOL` set to `SSL` or `SASL_SSL`, the database with `sslmode=require` or stronger in `TP_DATABASE_URL`. The security-posture check `backends_use_tls` warns when any of them is plaintext; it does not block start-up |
| Windows hosts | Microsoft Defender real-time protection can refuse to read stored attack-event files (an exclusion for the blob directory is needed) and removed a scanner module during development. Tests that read real captures run in a Linux container on such hosts; Defender settings are never changed by the product or its tests |
| Live tests | The opt-in live tests (Elasticsearch/OpenSearch, Redpanda, MinIO, real Wazuh) do not run in CI; Anthropic and Mistral are supported but not live-verified |
| Deferred | Billing, and Kubernetes beyond the shipped Helm chart |

**Security assurance**

| Limit | Detail |
|---|---|
| No external penetration test yet | Internal testing only |
| ZAP SQL-injection alerts | 55 of 58 instances were shown to be false positives by live differential replay (the 2 added by the release-candidate scan, on `POST /v1/cases/{case_id}/action-requests` and `POST /v1/decoys`, gave identical answers to true, false and nonsense values). The other 3 were deliberately not replayed (destructive) and rest on code review only: `POST /v1/platform/kill-switch` fields `scope` and `tenant_id`, and `PUT /v1/admin/audit-sink` field `kind` |
| Lab test fixtures | The lab Wazuh agent image (`tp-prod-wazuh-agent`) is a fixture for the host-isolation proof, not part of the product and not in the register gate; it had 20 open high or critical OS findings at scan time (2026-11-08). The indexer security overlay is **[confirm at release]**: it is applied on build r3-be271a3 (`indexer-security-be.log` and `siem-isolation-be.log`: 0 failed); `TP_RUN_DEADLINE_S` of 900 is lab-only (production 90 s) |
| Demo data | The demo seed (invented tenants Acme Retail and Globex Health, their users and history) is development and test code only. It ships inside the API image but cannot run in production: the seed refuses the production profile, `TP_SEED_ON_START` is refused there, and the API will not start if any demo account or the demo password exists. Every screenshot, video and measurement in this README uses the scan tenants with replayed public data instead |
| Console steps not verified end to end | Seen working on the live stack in the final console pass: the protection hub, the four category pages, repository scans (a real public repository, and the read-only view for an auditor), AI agent safety including the collector panel, notification rules with a real test delivery, the service-account page, host isolation and release on the lab agent. **Not seen live:** (1) the optional note on acknowledging a page: no page was acknowledged on purpose (a page is a real on-call event), so the note display is covered by unit tests only; (2) the "seconds" settings field `repeat_after_s` in the detector settings form: it is covered by unit tests and exists in the code, but the live stack predates it **[confirm at release]**; (3) retrying a partially retained export, unless the storage check ran; (4) the security-posture review's "Not reported" items and the shared knowledge document, which have no real data on the stack; (5) host isolation inside the L2 end-to-end flow (the live isolation proof on the lab agent covers a real isolation); (6) a hosted AI provider in the console (none is configured); (7) what each page shows when the API is unreachable: the honest "could not be read" states (health banner, kill-switch panel, overview lists, alert actions, case actions, open tasks) are unit-tested and reviewed in code, because the live test suite does not break the stack on purpose **[confirm at release]**. |


## Third-party components and data

TriagePilot's own code is proprietary. It reads public threat data that is **fetched at deploy time and never baked into an image**, and every file is checked against a pinned sha256:

| Data | Terms | Used for |
|---|---|---|
| MITRE ATT&CK (v20.1) | MITRE's royalty-free terms: MITRE's copyright designation and licence must accompany it (reproduced in `THIRD_PARTY_NOTICES.txt`) | technique names, tactics and summaries in alerts and the console |
| CISA Known Exploited Vulnerabilities | CC0 1.0 | exploited-vulnerability enrichment |
| SigmaHQ rules | Detection Rule License 1.1: rule authors must be retained | the rule library a customer imports from |
| OpenSSF malicious-packages (index built from it) | Apache-2.0 | the repository scanner's malicious-package check only (optional) |

Test and measurement data (OTRF Security-Datasets, MIT; Splunk attack_data, Apache-2.0; EVTX-ATTACK-SAMPLES, GPL-3.0) is not shipped and a customer deployment does not need it.

**Third-party services.** The default stack starts these as separate, unmodified upstream images that the deployer's Docker or Kubernetes pulls from their registries, pinned by digest; we do not republish them. Several are under source-available or copyleft terms that a deployer must accept or replace:

| Image | Terms |
|---|---|
| Redis 7.4 | RSALv2 or SSPLv1 (source-available) |
| MinIO (community fork) and its setup client (`pgsty/mc`, pulled by the compose stack) | AGPL-3.0 |
| Grafana | AGPL-3.0 |
| Redpanda | Business Source License 1.1, with a use grant |
| Elasticsearch (optional profile) | Elastic License 2.0 |
| Wazuh manager (optional profile) | GPL-2.0 |
| Ollama (optional local model runner) | MIT; **the models run in it carry their own licences** |

The full notices, with licences and sources for each, are in `THIRD_PARTY_NOTICES.txt` (the Python and JavaScript package licences were re-checked on 2026-11-08: 59 Python and 95 JavaScript production packages; the only copyleft ones are the LGPL psycopg and psycopg-binary and the MPL certifi and orjson; the PDF image's pyphen is offered under GPL, LGPL or MPL and is used under the MPL/LGPL option). A licence scan of the seven product images (Trivy, package metadata, 2026-11-08) found no network-copyleft package in any image we build, after the backup image's MinIO client (AGPL) was replaced by rclone (MIT); the remaining entries are the usual GPL/LGPL operating-system packages of the Debian and Alpine bases, shipped as separate programs. The full licence texts of every production Python and JavaScript package ship inside the images (`THIRD_PARTY_LICENSES_PY.txt`, `/THIRD_PARTY_LICENSES_JS.txt`) and are linked from the console's About page.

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
  schemas/          shared Pydantic contracts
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
deploy/           dev, prod (compose + every image), scan (lab overlay), helm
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
`env -u DOCKER_HOST docker --context desktop-linux compose -f deploy/dev/docker-compose.yml --env-file .env --profile full up -d --build`
(PowerShell: `$env:DOCKER_HOST=$null; docker --context desktop-linux ...`). If a host port is taken, set `TP_PG_PORT`, `TP_REDIS_PORT`
or `TP_API_PORT`. The worker containment checks run with
`env -u DOCKER_HOST DOCKER_CONTEXT=desktop-linux sh Security/scanners/worker_isolation_check.sh`.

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
bundled catalog (`triagepilot.model_gateway.registry`) carries recommended defaults and prices; the recommended model for every purpose is the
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
fast one. This test is part of the local test suite, which is not in the repository; from a clone, use
`TRIAGEPILOT_LIVE_TESTS=1 uv run python scripts/live_api_check.py --provider openai` (or `moonshot`), which runs the same
hosted path through the API with the key from `.env`, never prints it, and removes it afterwards.) It needs both the key and `TRIAGEPILOT_LIVE_TESTS=1` on purpose: it spends real money (a few cents), and a
key that happens to be set in your shell must not start paying for model calls by itself. Without them the test is
skipped. The default test suite never calls a provider: each adapter is exercised against scripted fake servers
(success, 401, 429, 5xx, malformed JSON, timeout) in `tests/ai/model_gateway/test_provider_contract.py`, the eval gate
`cross_provider_contract_failures` runs the same investigation, report and failure scripts through all four, and the
smoke logic is exercised offline in `tests/ai/model_gateway/test_live_smoke_harness.py`. Those fakes follow the providers' documented
response shapes, not recordings, so only the call to the real API is untested until you run the live test.

**Live-verified (2026-10-28):** the smoke test passes fully hosted on OpenAI (`gpt-6-luna`, and the default
`gpt-6.1-sol`/`gpt-6.1-terra`; about $0.002 and $0.03 per run) and Moonshot (`kimi-k3.1-pro-highspeed`, about 7k tokens,
unpriced; not repeatable with the key available on 2026-11-08, which Moonshot rejects). Anthropic and Mistral are supported but not live-verified (not required for this release). Each provider has a model card (what was verified live, measured
latencies, what could not be confirmed, what data is sent after redaction, and the provider's public retention and training
terms with their source URLs and retrieval date) in `AI/evals/reports/model_card_<provider>.json`.

**What leaves the deployment, and what the AI may decide.** Before any hosted call, host, user, IP, domain, URL, hash, process and
resource values are replaced with typed tokens (`HOST_1`, `USER_3`, `IP_2`, ...); the mapping lives in memory for that one call and the
tokens in the answer are swapped back before verification and storage (`AISettings.pseudonymize_entities`, default on; gate:
`AI/evals/pseudonymisation.py`, no raw value in any outbound body across all 163 scenarios, no result change). It is a data-minimisation
measure, not an anonymisation guarantee: free text that names an entity in an unregistered spelling can still carry it. Separately,
AI verdicts are advisory (`AISettings.ai_verdicts_advisory`, default on): priority comes from the deterministic score and its forced
rules, a verdict or proposed action never closes, suppresses or de-escalates anything, and every verdict needs an analyst disposition
(`triagepilot.investigations.advisory_policy()`).

**How the AI is evaluated (Phase 4).** `python -m evals.runner --strict` gates, on the deterministic path with no network:
the 163-scenario `expanded-v2` set (Wazuh, Elastic, Kubernetes audit, cloud, proxy and identity, including benign look-alikes,
multi-stage chains and noisy or partial data; every label has a rationale and a blind second-pass review, and metrics are
reported per source and per priority with 95% intervals on a held-out test split); and a prompt-injection red team (81
payload families, twelve categories, placed in every normalized field the connectors produce, run against a model that obeys
whatever it finds) which must show zero obeyed instructions, zero unsafe actions and zero rendered exfiltration links (committed report of 2026-11-08: 227 placement sites, 3,633 scripted runs, 0 obeyed, 0 unsafe actions, 0 rendered exfiltration links; 3,552 more behind the hosted-flagged adversary, which sees only pseudonymised text, with 0 raw entity leaks. The adversary is a scripted stand-in, not a model). The injection tripwire scans text under known vendor descriptive keys
(Wazuh `sca.check.*`, `vulnerability.*`, `rule.description`) with stricter heuristics so benchmark and advisory prose is not flagged; that key list is an allowlist in
`triagepilot/model_gateway/safety.py`, so a new vendor's descriptive fields must be added there (until then they are scanned in full and can over-flag).
Labels are one analyst's judgement on fabricated data and were reviewed by model reviewers, not human analysts, so the numbers
are regression signals and evidence for a calibration proposal, not production accuracy. `risk-policy-1.4` is the default score policy: 1.3's High threshold of 57.5 and DCSync rule, plus a completeness guard (a score-only High/Critical on thin
input is capped at Medium and reviewed), two structured dampeners (a well-formed change-ticket id on every event, or LSASS access by a signed process of an
allow-listed security vendor: a cap at Medium with human review, never a suppression) and an AWS root-login-without-MFA rule. On the held-out split High
precision is 1.00 and High recall 0.78, Critical recall 0.70, so release gate 4 is still not met (`calibration_policy-1.4.json`,
`calibration_expanded-v2.json`, `gate4_views.json`, `release_gate_4` in the eval report). The ticket check is format-only: a fake ticket id still lands at
Medium and in the review queue. 1.0-1.3 stay frozen and retrievable. Two further forced rules (web shell, Kubernetes-secret-theft-to-cloud) were written after
the held-out misses were known, so they are an opt-in rule pack (`candidate-critical-rules-2026-10`, `triagepilot.risk_engine.with_rule_pack`), labelled not yet validated on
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
sh scripts/migrations_roundtrip.sh           # upgrade head -> downgrade base -> upgrade head on a throwaway Postgres (gate 6)
sh scripts/restore_drill.sh                  # backup -> fresh Postgres -> restore -> row-count/hash + migration-head check, RTO (gate 6)
sh scripts/restore_pitr_drill.sh             # WAL-G: crash the source, restore latest + to a timestamp; prints RPO and RTO
TP_COMPOSE="docker compose -p tp-prod -f deploy/prod/docker-compose.yml" sh Security/scanners/worker_isolation_check.sh
sh Security/scanners/run_all.sh static        # pip-audit, npm audit, bandit, gitleaks, trivy (gate 2); `live` adds the TLS/header check, ZAP, nuclei, schemathesis
python Security/exceptions/build_register.py deploy/prod/out/security --verify   # every open finding is accepted
sh scripts/loadtest/gate.sh                  # release gate 5 in one command: boot + seed + mixed load + burst -> PASS/FAIL
sh scripts/loadtest/run.sh step              # k6 ingest staircase over TLS (needs docker-compose.loadtest.yml)
EPS=500 sh scripts/loadtest/run.sh steady    # mixed load + 2x burst + recovery time (gate 5; exit 1 on any SLO miss)
sh scripts/loadtest/run.sh reads             # hot reads only
python scripts/live_proofs/connector_e2e.py  # SIEM connectors end to end. NEEDS the load-test overlay (docker-compose.loadtest.yml: the audited break-glass
                                             # login and lifted rate limits, never for production; it seeds nothing) plus the scan overlay for its accounts (tenant tnt_scan_a,
                                             # <role>@a.scan.example) plus --profile siem, and runs inside the edge network (see its docstring). A bootstrap-only stack has no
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

**Response actions in the bundled stack.** Approved response actions (isolate a host, disable an account, block an IP) go to the tenant's response connector. There is no simulator: a response connector is either a `webhook_action` bridge to your EDR or SOAR (signed action request and signed callback) or Wazuh active response (proven live in the lab on a real agent: isolate, then release). A tenant created by `bootstrap` has NO connectors, so its approved actions are refused with `CONNECTOR_UNAVAILABLE` until an admin adds one.

Images are pinned. Base images come from the ECR Public mirror of the Docker official images by default (no Docker Hub rate
limit); set `TP_BASE_REGISTRY=docker.io/library` to build from Docker Hub instead, as CI does (ECR rate-limits shared runners). Our
own images are always built, never pulled (services that reuse one have `pull_policy: never`), and
containers run non-root with read-only root filesystems, `cap_drop: ALL`, `no-new-privileges`, healthchecks and resource
limits (exceptions, each commented in the compose file: the egress gateway's nginx master, Elasticsearch, Wazuh and Keycloak).
Secrets are Docker secret files, read at start by `deploy/prod/with-secrets.sh` or by the image's own `*_FILE` support,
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
| SMTP | Not an environment setting: each tenant sets its mail server on its email notification channel in the console or API (host, port, from address, `tls`: `starttls` by default, `ssl` or `none`). Platform alert mail: `observability/alertmanager/alertmanager.yml` |
| S3 | Backups: `TP_BACKUP_S3_ENDPOINT`, `TP_BACKUP_S3_ACCESS_KEY`, `secrets/minio_backup_secret_key`; the app's object-store secret is `secrets/minio_app_secret_key`. WAL-G archiving: `TP_WALG_S3_ENDPOINT`, `TP_WALG_S3_PREFIX`, `TP_WALG_S3_ACCESS_KEY`, `TP_WALG_S3_REGION` (defaults: the bundled MinIO, `us-east-1`); its secret key stays the mounted file `secrets/minio_backup_secret_key`. A restore drill against another store needs the same four exported in the shell first |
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
(`build_register.py --verify`). As of 2026-11-07 (Trivy 0.64.1, images `r2-t1`) that is 67 entries, all due for review by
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
| M2 | Backend ↔ AI wired end to end | Done, in-process and through the containerised worker; Docker isolation verified 13/13 (`Security/scanners/worker_isolation_check.sh`) |
| M3 | Web console on the real API | Done: every screen and the Phase 2 pages pass browser tests against the live API |
| 1.5 | Agentic-threat detection: chain scoring, forced-Critical rules, review routing, decoys, agent identities and out-of-scope detection, kill switch | Done |
| 2 | Threat hunting, Intelligence, Reports | Done |
| 3 | Bring-your-own-key model selection (Claude, OpenAI, Mistral, Moonshot) per tenant; low-latency API | Done; live-verified through the full API on OpenAI and Moonshot (`scripts/live_api_check.py`) |
| 4 | Production readiness: OIDC/SCIM, prod profile and observability, live Wazuh/Elastic connectors, SOAR webhook actions, notifications, external audit sink, server-side PDF, Sigma rules, Elasticsearch search adapter, Kafka/Redpanda intake, retention/export/metering, customer portal | Done (migrations 0014-0038): async intake with batched consumers, deferred incident refresh, deferred audit chain, overload admission control, first-run tenant bootstrap; load gate passed at 35 events/s with 70 events/s bursts on 2026-11-01 (earlier build); the 2026-11-08 laptop runs failed the read targets (see Known limits) |
| M4 | Release gates: tenant isolation, approval bypass, prompt injection, citation validity, load-tested SLOs | Done: isolation, RLS, approvals, secrets and injection suites 353 passed on Postgres; red team 0 obeyed; load gate passed (see Status); AI quality gate met through the advisory policy (score recall below target) |

**Performance** (`scripts/bench.py`, seeded dev data, p95): every read endpoint 9–22 ms; investigation kickoff
121 ms on SQLite and about 220 ms on Postgres (SLO 300 ms). Investigations run on a bounded, per-tenant fair run
queue (`TP_MAX_CONCURRENT_RUNS`, default 8), so the request path only enqueues. SOC metrics read 15-minute rollups
that a background flusher keeps current (a write only appends a dirty-bucket mark; a read computes unflushed buckets live, so no request ever waits on a rollup lock): at 100k alerts a 92-day window takes 113 ms against 3.1 s for a full recount, and the
results are identical (`scripts/rebuild_rollups.py --verify`). Only one API process runs the report scheduler at a
time (a database lease).

Known limits today: the synchronous ingest path tops out at about 25 events/s per API worker per tenant (the asynchronous intake, `TP_INGEST_MODE=async`, is the way past it: a 2026-11-01 gate run passed at 35 events/s with 70 events/s bursts, see Known limits for the 2026-11-08 runs; with the async intake incidents are recomputed off the ingest turn, so an alert can be linked but not yet in an incident for up to 8 s: `TP_INCIDENT_REFRESH=inline` restores same-turn incidents at the price of throughput; routine alerts with no ATT&CK technique and priority at most medium are grouped into incidents of at most 50 alerts (`TP_CORRELATION_SIZE_CAP`), alerts with a technique or at high priority or above up to 1000); the opt-in live tests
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
- [Shared schemas](Backend/schemas/triagepilot_schemas/models.py)
- [Full product specification](TriagePilot_AI_Full_Project_Specification.docx)

## Security notes

- No secrets are committed. `.env` is git-ignored, and `scripts/dev.py` generates local secrets on first run.
- Report vulnerabilities privately to the repository owner, not in public issues.
- Compliance mappings (NIST CSF 2.0, SP 800-61r3, OWASP LLM Top 10, OCSF) are design references, not certifications.
- The audit log is hash-chained per tenant, but the chain is written off the request path: an event is hash-covered about 1-2 s after it commits (alerted if it takes longer), not at its own commit. In that window it is append-only for the application role but a database owner could alter it undetected; the external audit sink ships only chained events and is the control that holds against an owner. For high-assurance deployments configure the sink and page on `TPAuditChainLagging` / `TPAuditChainStalled`; the newest 1-2 s of events are not hash-covered until chained.

## License

Proprietary. All rights reserved.
