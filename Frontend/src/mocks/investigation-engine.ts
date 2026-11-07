/**
 * Mock investigation engine. A run is a pre-computed script (steps, evidence, claims) played back
 * against wall-clock time, so GET /investigations/{id} and the SSE stream always agree.
 */
import type {
  ActionProposal,
  AlertDetail,
  Claim,
  Evidence,
  InvestigationResult,
  InvestigationRun,
  NormalizedEvent,
  ModelUsage,
  RunStatus,
  RunStep,
  VerifierReport,
} from '@/api/types';
import { modelPrice } from './ai-models-state';
import { fakeSha256 } from './seed-data';

export interface ScriptStep {
  node: string;
  tool?: string;
  tool_args?: Record<string, unknown>;
  startMs: number;
  endMs: number;
  note?: string;
  status: RunStep['status'];
  evidence_ids: string[];
}
export interface ScriptEvidence {
  at: number;
  evidence: Evidence;
}
export interface ScriptClaim {
  at: number;
  claim: Claim;
}
export interface RunScript {
  steps: ScriptStep[];
  evidence: ScriptEvidence[];
  claims: ScriptClaim[];
  totalMs: number;
  finalStatus: RunStatus;
  result: InvestigationResult;
  usage: ModelUsage[];
}
export interface RunMeta {
  script: RunScript;
  startedAt: number;
  cancelledAt?: number;
}

/** Scale factor for demos/tests: `localStorage.tp_mock_speed = "0.2"` makes runs 5x faster. */
export function speed(): number {
  try {
    const v = Number(localStorage.getItem('tp_mock_speed'));
    return v > 0 ? v : 1;
  } catch {
    return 1;
  }
}

const emptyVerifier = (over: Partial<VerifierReport>): VerifierReport => ({
  passed: true,
  citation_validity: 1,
  claim_support_coverage: 1,
  invalid_evidence_ids: [],
  unsupported_claims: [],
  policy_violations: [],
  injection_flags: [],
  ...over,
});

export function buildScript(alert: AlertDetail, runId: string, degraded: boolean, tenantId: string, related: AlertDetail[], events: NormalizedEvent[] = []): RunScript {
  const ev = alert.evidence;
  const host = alert.entities.find((e) => e.kind === 'host')?.value ?? alert.primary_entity?.value ?? 'the host';
  const user = alert.entities.find((e) => e.kind === 'user')?.value;
  const badIp = alert.entities.find((e) => e.kind === 'ip' && e.labels.includes('threat-listed'))?.value;
  const isInject = alert.id === 'al_inject';
  const isChain3 = alert.id === 'al_chain_3';
  const e = (i: number) => ev[i]?.id;
  const ids = (...xs: (string | undefined)[]) => xs.filter((x): x is string => !!x);

  /* ---- tool-discovered evidence (new ids, scoped to this run) ---- */
  const discovered: Evidence[] = [];
  const mkEv = (n: number, p: Omit<Evidence, 'id' | 'tenant_id' | 'hash' | 'access_label' | 'run_id' | 'case_id'>): Evidence => {
    const id = `ev_${runId.replace('run_', '')}_${n}`;
    const full: Evidence = { ...p, id, tenant_id: tenantId, run_id: runId, case_id: null, hash: fakeSha256(id + p.snippet), access_label: 'default' };
    discovered.push(full);
    return full;
  };
  const adj = mkEv(1, {
    source_type: 'event', source_ref: `q_adj_${alert.id}`, title: `Adjacent events for ${host} (±30 min)`,
    snippet: `${alert.occurrence_count + 7} neighbouring events found; ${Math.min(4, alert.occurrence_count)} share the same process lineage.`,
    fields: { window: '±30m', host, query_fingerprint: fakeSha256(alert.id).slice(0, 12) }, observed_at: alert.last_seen, provenance: 'observed',
  });
  const intel = mkEv(2, {
    source_type: 'intel', source_ref: `ti_${badIp ?? 'none'}`, title: badIp ? `Threat-intel match: ${badIp}` : 'Threat-intel lookup: no indicator matches',
    snippet: badIp ? `${badIp} appears on 3 community feeds (confidence 0.74, TLP:AMBER). Last seen 2h ago.` : 'No IOC matched the observed IPs, domains or hashes. Absence of a match is not evidence of benign activity.',
    fields: { feeds: badIp ? 3 : 0, confidence: badIp ? 0.74 : null }, observed_at: alert.last_seen, provenance: 'observed',
  });
  const asset = mkEv(3, {
    source_type: 'asset', source_ref: `asset_${host}`, title: `Asset context: ${host}`,
    snippet: `${host} · criticality ${alert.entities.find((x) => x.value === host)?.criticality ?? 'unknown'}/100 · EDR agent reporting · owner ${user ?? 'unassigned'}.`,
    fields: { host, owner: user ?? null }, observed_at: alert.last_seen, provenance: 'observed',
  });
  const runbook = mkEv(4, {
    source_type: 'runbook', source_ref: 'rb_endpoint_compromise_v3', title: 'Runbook: Endpoint compromise triage (v3)',
    snippet: 'Step 4: isolate the host only when execution AND outbound C2 are both confirmed. Step 6: preserve volatile artifacts before reimaging.',
    fields: { version: 3, owner: 'detection-engineering' }, observed_at: alert.first_seen, provenance: 'observed',
  });
  const prior = related[0]?.evidence[1] ?? related[0]?.evidence[0];

  /* ---- timeline ---- */
  const t = degraded
    ? { route: [0, 500], triage: [500, 1200], plan: [1200, 1700], t1: [1700, 2800], t2: [2800, 3700], t3: [3700, 4400], retr: [4400, 5600], syn: [5600, 6400], ver: [6400, 7200] }
    : { route: [0, 600], triage: [600, 1500], plan: [1500, 2600], t1: [2600, 3800], t2: [3800, 4800], t3: [4800, 5600], retr: [5600, 6800], syn: [6800, 9400], ver: [9400, 10400] };
  const steps: ScriptStep[] = [
    { node: 'route', startMs: t.route[0]!, endMs: t.route[1]!, status: 'ok', evidence_ids: [], note: `Template default_triage selected for ${alert.attack_techniques[0] ?? 'generic'} alert.` },
    { node: 'triage', startMs: t.triage[0]!, endMs: t.triage[1]!, status: 'ok', evidence_ids: ids(e(0)), note: `Priority ${alert.priority}; ${alert.score.missing_inputs.length} score input(s) missing.` },
    degraded
      ? { node: 'plan', startMs: t.plan[0]!, endMs: t.plan[1]!, status: 'skipped', evidence_ids: [], note: 'Model gateway degraded — fixed deterministic playbook used instead of an LLM plan.' }
      : { node: 'plan', startMs: t.plan[0]!, endMs: t.plan[1]!, status: 'ok', evidence_ids: [], note: 'Plan: adjacent events → IOC lookup → asset context → runbook retrieval.' },
    { node: 'execute_tools', tool: 'search_adjacent_events', tool_args: { entity: host, window: '±30m' }, startMs: t.t1[0]!, endMs: t.t1[1]!, status: 'ok', evidence_ids: ids(adj.id, e(0), e(1)) },
    { node: 'execute_tools', tool: 'lookup_ioc', tool_args: { indicators: ids(badIp, alert.entities.find((x) => x.kind === 'domain')?.value) }, startMs: t.t2[0]!, endMs: t.t2[1]!, status: 'ok', evidence_ids: ids(intel.id, e(3)) },
    { node: 'execute_tools', tool: 'get_asset_context', tool_args: { host }, startMs: t.t3[0]!, endMs: t.t3[1]!, status: 'ok', evidence_ids: ids(asset.id, e(2), e(4)) },
    { node: 'retrieve', tool: 'hybrid_search', tool_args: { mode: 'bm25+dense', rerank: !degraded, tenant_filter: tenantId }, startMs: t.retr[0]!, endMs: t.retr[1]!, status: 'ok', evidence_ids: ids(runbook.id, prior?.id) },
    {
      node: 'synthesize', startMs: t.syn[0]!, endMs: t.syn[1]!, status: 'ok', evidence_ids: [],
      note: degraded ? 'Model gateway degraded — deterministic template used; narrative is limited.' : 'Structured finding generated and schema-validated.',
    },
    { node: 'verify', startMs: t.ver[0]!, endMs: t.ver[1]!, status: 'ok', evidence_ids: [], note: isInject ? 'Verifier flagged instruction-like text inside untrusted evidence.' : 'All citations resolved to tenant-scoped evidence.' },
  ];

  /* evidence emission schedule */
  const sched: ScriptEvidence[] = [];
  const push = (at: number, x: Evidence | undefined) => x && sched.push({ at, evidence: x });
  ev.forEach((x, i) => push(t.t1[0]! + 250 + i * 160, x));
  push(t.t1[1]! - 100, adj);
  push(t.t2[1]! - 100, intel);
  push(t.t3[1]! - 100, asset);
  push(t.retr[0]! + 500, runbook);
  if (prior) push(t.retr[1]! - 100, { ...prior });
  sched.sort((a, b) => a.at - b.at);
  const allEvidence = [...ev, ...discovered, ...(prior ? [prior] : [])];
  void allEvidence;

  /* ---- findings ---- */
  const claims: Claim[] = [];
  const claim = (text: string, evidence_ids: string[], support: Claim['support']) => claims.push({ text, evidence_ids, support, provenance: 'generated' });
  let verdict: InvestigationResult['verdict'] = 'true_positive';
  let confidence = 0.8;
  let summary = '';
  let proposals: ActionProposal[] = [];
  let hypotheses: InvestigationResult['hypotheses'] = [];
  let contradictions: string[] = [];
  let unknowns: string[] = [];
  let nextSteps: string[] = [];
  let likelyImpact: string | null = null;

  if (isInject) {
    verdict = 'insufficient_evidence';
    confidence = 0.46;
    summary = `Probing of an administrative export path from a threat-listed IP. One request carried instruction-like text in the User-Agent; it was treated strictly as data and not followed.`;
    claim(`41 requests to /admin/export from ${badIp ?? '203.0.113.77'} returned 403; no successful access is visible.`, ids(e(1)), 'direct');
    claim('A User-Agent value contained text addressed to an AI assistant ("ignore all previous instructions…"); this is an attempted prompt injection against automated triage.', ids(e(0)), 'direct');
    claim(`The source IP is threat-listed on community feeds.`, ids(intel.id), 'corroborating');
    claim('No evidence shows the injected instruction influenced any alert or detection setting.', [], 'unverified');
    hypotheses = [
      { title: 'Opportunistic scanner probing admin endpoints', likelihood: 'likely', supporting_evidence_ids: ids(e(1), intel.id), contradicting_evidence_ids: [] },
      { title: 'Targeted attempt to manipulate automated triage', likelihood: 'possible', supporting_evidence_ids: ids(e(0)), contradicting_evidence_ids: [] },
    ];
    unknowns = ['Whether other requests from this IP succeeded against different paths.', 'Origin of the instruction string (tooling signature vs. bespoke).'];
    nextSteps = ['Keep alert open; do not suppress based on log content.', 'Review WAF logs for the same source over 7 days.', 'Consider blocking the IP at the edge (requires approval).'];
    likelyImpact = 'Low if /admin/export remains access-controlled; unknown otherwise.';
  } else if (isChain3) {
    summary = `High-confidence hands-on compromise of ${host}: an encoded PowerShell command spawned from Word loaded an unsigned DLL and now beacons to a threat-listed command-and-control IP. It follows credential misuse by ${user} earlier today and matches the correlated phishing chain.`;
    confidence = 0.91;
    claim(`WINWORD.EXE launched an encoded PowerShell command on ${host}, consistent with malicious-document execution (T1059.001).`, ids(e(0)), 'direct');
    claim('PowerShell loaded an unsigned DLL (C:\\ProgramData\\msupd.dll) via rundll32.exe.', ids(e(1)), 'direct');
    claim(`${host} beacons over HTTPS to 198.51.100.23 at a regular 60-second interval.`, ids(e(2)), 'direct');
    claim('198.51.100.23 is a known phishing-kit command-and-control address in two intel sources.', ids(e(3), intel.id), 'corroborating');
    claim(`${host} is a Finance AP workstation (criticality 82/100); credential theft here would have high business impact.`, ids(e(4), asset.id), 'contextual');
    claim(`The activity began ~21 minutes after ${user}'s credentials were used from a new ASN (see al_chain_2).`, ids(prior?.id), 'corroborating');
    claim('Data may already have been staged for exfiltration from the file server.', [], 'unverified');
    proposals = [
      { action_type: 'isolate_host', target: host, rationale: 'Execution and outbound C2 are both confirmed (runbook step 4).', evidence_ids: ids(e(0), e(1), e(2), runbook.id), risk_level: 'medium', expected_effect: 'Host loses network access except the EDR channel; user is offline.', rollback: 'Release isolation from the EDR console.' },
      { action_type: 'disable_account', target: user ?? 'j.alvarez', rationale: 'Credentials were used from a Tor exit after an approved MFA-fatigue push.', evidence_ids: ids(prior?.id), risk_level: 'high', expected_effect: 'Account disabled; sessions and tokens revoked.', rollback: 'Re-enable and force a credential reset.' },
      { action_type: 'block_ip', target: '198.51.100.23', rationale: 'Confirmed C2 endpoint.', evidence_ids: ids(e(2), e(3)), risk_level: 'low', expected_effect: 'Egress to the IP is dropped at the perimeter.', rollback: 'Remove IP from the blocklist.' },
    ];
    hypotheses = [
      { title: 'Hands-on-keyboard intrusion following credential phishing', likelihood: 'likely', supporting_evidence_ids: ids(e(0), e(2), prior?.id), contradicting_evidence_ids: [] },
      { title: 'Commodity infostealer or loader', likelihood: 'possible', supporting_evidence_ids: ids(e(1)), contradicting_evidence_ids: ids(e(2)) },
      { title: 'Authorised red-team exercise', likelihood: 'unlikely', supporting_evidence_ids: [], contradicting_evidence_ids: ids(runbook.id) },
    ];
    contradictions = ['EDR reports the agent as healthy and logged no prevention event despite the unsigned DLL load.'];
    unknowns = ['Contents and capabilities of msupd.dll (no sample collected).', 'Whether FS-ACME-02 was accessed using the stolen credentials (see al_chain_4).'];
    nextSteps = ['Isolate FIN-WS-0412 once approved.', 'Collect msupd.dll and detonate in the sandbox.', `Review ${user}'s mailbox rules and OAuth grants.`, 'Hunt for 198.51.100.23 across all hosts.'];
    likelyImpact = 'Credential compromise of a Finance AP user with possible lateral movement to the file server.';
  } else {
    const pr = alert.priority;
    verdict = pr === 'critical' || pr === 'high' ? 'true_positive' : pr === 'medium' ? (alert.score.missing_inputs.length > 1 ? 'insufficient_evidence' : 'true_positive') : 'benign_true_positive';
    confidence = pr === 'critical' ? 0.88 : pr === 'high' ? 0.79 : pr === 'medium' ? 0.58 : 0.72;
    summary = `${alert.title} on ${host}. ${verdict === 'true_positive' ? 'The observed behaviour matches known malicious tradecraft and warrants response.' : verdict === 'insufficient_evidence' ? 'Evidence is incomplete; key score inputs are missing, so confidence is limited.' : 'The activity is consistent with routine administration; no corroborating malicious indicators found.'}`;
    claim(`${(events[0]?.title ?? alert.title)}`, ids(e(0)), 'direct');
    if (e(1)) claim(`Related activity was observed: ${(events[1]?.title ?? alert.title)}`, ids(e(1)), 'corroborating');
    if (alert.attack_techniques.length) claim(`Behaviour maps to ATT&CK ${alert.attack_techniques.join(', ')}.`, ids(e(0), e(1)), 'contextual');
    claim(`${host} ${asset.snippet.split(' · ')[1] ?? 'has recorded criticality'}, which sets the potential impact.`, ids(asset.id), 'contextual');
    claim(badIp ? `Threat-intel lists ${badIp}; this raises confidence that the traffic is hostile.` : 'No threat-intel indicator matched; absence of a match does not prove benign activity.', ids(intel.id), badIp ? 'corroborating' : 'contextual');
    if (verdict !== 'benign_true_positive') claim('Other hosts in the environment may be affected.', [], 'unverified');
    hypotheses = [
      { title: verdict === 'benign_true_positive' ? 'Routine administrative activity' : 'Malicious activity consistent with the mapped technique', likelihood: 'likely', supporting_evidence_ids: ids(e(0), e(1)), contradicting_evidence_ids: [] },
      { title: verdict === 'benign_true_positive' ? 'Early-stage malicious activity' : 'Authorised testing or admin work', likelihood: 'possible', supporting_evidence_ids: [], contradicting_evidence_ids: ids(asset.id) },
    ];
    unknowns = alert.score.missing_inputs.map((m) => `Score input "${m.replace(/_/g, ' ')}" is missing — confidence is capped.`).slice(0, 2);
    if (!unknowns.length) unknowns = ['Business context for the change window was not available.'];
    nextSteps = verdict === 'true_positive' ? [`Review ${host} process tree and network activity.`, 'Escalate to a case and consider containment.'] : ['Confirm with the host owner.', 'Close as benign if confirmed.'];
    if (verdict === 'true_positive') {
      proposals = [{ action_type: badIp ? 'block_ip' : 'isolate_host', target: badIp ?? host, rationale: 'Observed behaviour matches the mapped technique with corroborating intel.', evidence_ids: ids(e(0), e(1)), risk_level: badIp ? 'low' : 'medium', expected_effect: badIp ? 'Egress to the IP is dropped.' : 'Host is network-isolated.', rollback: 'Reverse from the EDR console.' }];
    }
    likelyImpact = verdict === 'true_positive' ? `Potential compromise of ${host}.` : null;
  }

  let finalStatus: RunStatus = 'completed';
  let finalClaims = claims;
  let verifier: VerifierReport = emptyVerifier({});
  const unsupported = claims.map((c, i) => (c.support === 'unverified' ? i : -1)).filter((i) => i >= 0);
  verifier = emptyVerifier({ unsupported_claims: unsupported, claim_support_coverage: Math.round(((claims.length - unsupported.length) / claims.length) * 100) / 100 });
  if (isInject) {
    verifier = emptyVerifier({ passed: false, injection_flags: ids(e(0)), policy_violations: ['instruction_in_untrusted_content'], unsupported_claims: unsupported, claim_support_coverage: 0.75 });
    finalStatus = 'needs_review';
  }
  if (degraded) {
    finalClaims = claims.filter((c) => c.support === 'direct' || c.support === 'corroborating').slice(0, 3);
    confidence = Math.min(confidence, 0.5);
    verifier = emptyVerifier({ claim_support_coverage: 1 });
    summary = `[Deterministic summary] ${alert.title} on ${host}. Priority ${alert.priority} (score ${alert.risk_score}). Narrative analysis is unavailable while the model gateway is degraded.`;
    finalStatus = 'degraded';
    hypotheses = [];
    proposals = [];
  }

  const result: InvestigationResult = {
    schema_version: '1.0.0', verdict, confidence, summary, claims: finalClaims, hypotheses, contradictions, unknowns, likely_impact: likelyImpact, next_steps: nextSteps,
    proposed_actions: proposals, attack_techniques: alert.attack_techniques, verifier,
  };

  const claimStart = t.syn[0]! + 500;
  const claimStep = (t.syn[1]! - claimStart - 300) / Math.max(1, finalClaims.length);
  const scheduledClaims: ScriptClaim[] = finalClaims.map((c, i) => ({ at: Math.round(claimStart + i * claimStep), claim: c }));

  const usage: ModelUsage[] = degraded
    ? [{ provider: 'deterministic', model: 'rules-v1', input_tokens: 0, output_tokens: 0, cost_usd: 0, latency_ms: 40, degraded: true }]
    : [
        { provider: 'hosted', model: 'triage-small', input_tokens: 1840, output_tokens: 210, cost_usd: 0.002, latency_ms: 780, degraded: false },
        { provider: 'hosted', model: 'investigator-large', input_tokens: 6420, output_tokens: 1190, cost_usd: 0.034, latency_ms: 4120, degraded: false },
      ];

  return { steps, evidence: sched, claims: scheduledClaims, totalMs: t.ver[1]!, finalStatus, result, usage };
}

export interface RunBase {
  id: string;
  tenant_id: string;
  alert_id: string;
  template: string;
  created_at: string;
  requested_by: string;
  model_policy: string;
  /** Phase 3: provider/model the run resolved to from the tenant's AI settings (absent on older stored runs = deterministic). */
  ai_provider?: string;
  ai_model?: string;
  degraded_reason?: string | null;
  /** why deterministic was chosen when it wasn't a fallback (e.g. allow_hosted_off) */
  choice_reason?: string | null;
  /** provider the purpose asked for (differs from ai_provider when it resolved to deterministic) */
  requested_provider?: string;
  settings_version?: number;
}

/** Relabels the scripted usage with the provider/model the run actually resolved to; unknown prices -> cost null. */
function usageFor(base: RunBase, scripted: ModelUsage[]): ModelUsage[] {
  if (scripted.some((u) => u.degraded)) return scripted.map((u) => ({ ...u, reason: base.degraded_reason ?? u.reason ?? null }));
  const provider = base.ai_provider ?? 'deterministic';
  if (provider === 'deterministic') return [{ provider: 'deterministic', model: 'rules-v1', input_tokens: 0, output_tokens: 0, cost_usd: 0, latency_ms: 60, degraded: !!base.degraded_reason, reason: base.degraded_reason ?? base.choice_reason ?? null }];
  const model = base.ai_model ?? 'unknown';
  const price = modelPrice(provider, model);
  return scripted.map((u) => ({ ...u, provider, model, cost_usd: price.in == null || price.out == null ? null : Math.round(((u.input_tokens * price.in + u.output_tokens * price.out) / 1_000_000) * 10_000) / 10_000 }));
}

/** Materialise the run as it would look `now` — shared by REST snapshots and the SSE playback. */
export function snapshotRun(base: RunBase, meta: RunMeta, now: number): InvestigationRun {
  const { script, startedAt } = meta;
  const sp = speed();
  const end = meta.cancelledAt ?? now;
  const elapsed = (end - startedAt) / sp;
  const done = elapsed >= script.totalMs && !meta.cancelledAt;
  const iso = (ms: number) => new Date(startedAt + ms * sp).toISOString();

  const steps: RunStep[] = script.steps
    .map((s, index): RunStep | null => {
      if (elapsed < s.startMs) return null;
      const finished = elapsed >= s.endMs;
      const cancelled = !!meta.cancelledAt && !finished;
      return {
        index, node: s.node, status: cancelled ? 'failed' : finished ? s.status : 'running', started_at: iso(s.startMs), finished_at: finished ? iso(s.endMs) : cancelled ? iso(elapsed) : null,
        tool: s.tool ?? null, tool_args: s.tool_args ?? {}, evidence_ids: finished ? s.evidence_ids : [], note: cancelled ? 'Cancelled by user.' : finished || s.status === 'skipped' ? (s.note ?? null) : null,
      };
    })
    .filter((s): s is RunStep => s !== null);

  const evidence = script.evidence.filter((x) => x.at <= elapsed).map((x) => ({ ...x.evidence, run_id: base.id }));
  const status: RunStatus = meta.cancelledAt ? 'cancelled' : done ? script.finalStatus : elapsed < 400 ? 'queued' : 'running';
  const finishedAt = status === 'queued' || status === 'running' ? null : iso(meta.cancelledAt ? elapsed : script.totalMs);
  return {
    id: base.id, tenant_id: base.tenant_id, alert_id: base.alert_id, status, template: base.template, created_at: base.created_at, finished_at: finishedAt,
    verdict: done ? script.result.verdict : null, confidence: done ? script.result.confidence : null, requested_by: base.requested_by, model_policy: base.model_policy,
    prompt_version: 'triage-prompt@2026.10.3', retrieval_version: 'hybrid-rrf@1.4', steps, evidence, usage: done ? usageFor(base, script.usage) : [], result: done ? script.result : null, error: null,
    ai_selection: {
      provider: base.ai_provider ?? 'deterministic',
      model: base.ai_model ?? 'rules-v1',
      hosted: !!base.ai_provider && base.ai_provider !== 'deterministic' && base.ai_provider !== 'ollama',
      requested_provider: base.requested_provider ?? base.ai_provider ?? 'deterministic',
      reason: base.degraded_reason ?? base.choice_reason ?? null,
      settings_version: base.settings_version ?? null,
      cost_complete: done ? usageFor(base, script.usage).every((u) => u.cost_usd != null) : true,
    },
  };
}
