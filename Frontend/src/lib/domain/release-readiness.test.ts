import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { SystemHealth } from '@/api/types';
import type { AiAgentSafety, ProtectionSummary } from './detectors';
import { NOT_REPORTED_BY_ANY_API, buildReadiness, countReadiness, readinessLine } from './release-readiness';
import type { SecurityPosture } from './security-posture';

/**
 * The summary and the AI agent safety answers are the REAL examples committed with the API (core/openapi_response_examples.json); health and posture are written out in the shape of their types
 * (the API's examples file has no example of them). Each test changes one field of an otherwise healthy answer and checks what the row says.
 */
const FILE = path.resolve(process.cwd(), '../Backend/api/triagepilot_api/core/openapi_response_examples.json');
const have = existsSync(FILE);
const ex = have ? (JSON.parse(readFileSync(FILE, 'utf8')) as Record<string, { example: { data: unknown } }>) : {};
const real = <T,>(op: string) => ex[op]!.example.data as T;

const health = (patch: Partial<SystemHealth> = {}): SystemHealth => ({ api: 'ok', db: 'ok', queue: 'ok', search: 'ok', model_gateway: { status: 'ok', provider: 'deterministic', degraded: false }, kill_switch: { engaged: false }, ...patch });
const posture = (patch: Partial<SecurityPosture> = {}): SecurityPosture => ({
  generated_at: '2026-11-08T08:00:00Z', profile: 'prod',
  authentication: { oidc_enabled: true, oidc_issuer_host: 'idp.example', local_login_enabled: false, local_login_is_break_glass: false, password_min_length: 12, mfa: { state: 'delegated_to_idp', detail: '' }, oidc_role_map_entries: 3 },
  sessions: { access_token_ttl_s: 900, refresh_absolute_ttl_s: 86400, refresh_idle_ttl_s: 3600, active_sessions_in_tenant: 2, reauth_required_for_approvals: true },
  prod_config: { ok: true, problems: [] },
  checks: [{ id: 'a', title: 'A', status: 'pass', detail: '' }, { id: 'b', title: 'B', status: 'pass', detail: '' }],
  security_exceptions: { state: 'reported', open_count: 0, by_severity: { critical: 0, high: 0, medium: 0, low: 0 }, items: [] },
  last_scan: { state: 'reported', scanned_at: '2026-11-07T10:00:00Z', tools: [{ name: 'trivy', status: 'pass', findings: { critical: 0, high: 0, medium: 0, low: 0 } }] },
  ...patch,
});
const none = { data: null, isLoading: false, isError: true };
const row = (rows: ReturnType<typeof buildReadiness>, id: string) => rows.find((r) => r.id === id)!;

describe('release readiness: what a row says for each answer', () => {
  const ok = { health: { data: health() }, posture: { data: posture() }, summary: { data: { categories: [], generated_at: '' } as ProtectionSummary }, safety: { data: { guardrails: [], agents: [], findings_7d: 0 } as AiAgentSafety } };

  it('a healthy platform and posture are ready, but multi-factor sign-in is never ready (the identity provider owns it)', () => {
    const rows = buildReadiness(ok);
    for (const id of ['platform', 'kill_switch', 'prod_config', 'security_checks', 'security_exceptions', 'last_scan']) expect(row(rows, id).status, id).toBe('ready');
    expect(row(rows, 'mfa').status).toBe('unknown');
  });
  it('anything the platform cannot read is unknown, never ready, and says so', () => {
    const rows = buildReadiness({ health: none, posture: none, summary: none, safety: none });
    expect(rows.every((r) => r.status === 'unknown')).toBe(true);
    expect(row(rows, 'platform').detail).toMatch(/could not be read.*nothing is claimed/);
    expect(readinessLine(countReadiness(rows))).toBe(`${rows.length} unknown`);
  });
  it('a service that is not ok, a degraded model gateway or an engaged kill switch need attention', () => {
    const rows = buildReadiness({ ...ok, health: { data: health({ db: 'down', model_gateway: { status: 'degraded', provider: 'anthropic', degraded: true }, kill_switch: { engaged: true } }) } });
    expect(row(rows, 'platform')).toMatchObject({ status: 'attention' });
    expect(row(rows, 'platform').detail).toContain('database: down');
    expect(row(rows, 'platform').detail).toContain('model gateway degraded');
    expect(row(rows, 'kill_switch').status).toBe('attention');
    expect(row(buildReadiness({ ...ok, health: { data: health({ kill_switch: undefined }) } }), 'kill_switch').status).toBe('unknown');
  });
  it('a non-production profile, configuration problems, failing or warning checks, serious exceptions and a failing scan need attention', () => {
    const bad = posture({
      profile: 'dev', prod_config: { ok: false, problems: ['TP_SECRET_KEY is the default'] },
      checks: [{ id: 'a', title: 'A', status: 'fail', detail: '' }, { id: 'b', title: 'B', status: 'warn', detail: '' }, { id: 'c', title: 'C', status: 'pass', detail: '' }],
      security_exceptions: { state: 'reported', open_count: 2, by_severity: { critical: 0, high: 1, medium: 1, low: 0 }, items: [] },
      last_scan: { state: 'reported', scanned_at: null, tools: [{ name: 'trivy', status: 'fail', findings: { critical: 1, high: 0, medium: 0, low: 0 } }] },
    });
    const rows = buildReadiness({ ...ok, posture: { data: bad } });
    expect(row(rows, 'prod_config').status).toBe('attention');
    expect(row(rows, 'prod_config').detail).toContain('"dev"');
    expect(row(rows, 'security_checks')).toMatchObject({ status: 'attention', detail: '1 failing, 1 warning, 1 passing' });
    expect(row(rows, 'security_exceptions')).toMatchObject({ status: 'attention', detail: '2 open (0 critical, 1 high, 1 medium, 0 low).' });
    expect(row(rows, 'last_scan')).toMatchObject({ status: 'attention', detail: 'Failing: trivy.' });
  });
  it('a source that is not_reported is unknown, never zero or clean', () => {
    const p = posture({ security_exceptions: { state: 'not_reported', open_count: 0, by_severity: { critical: 0, high: 0, medium: 0, low: 0 }, items: [] }, last_scan: { state: 'not_reported', scanned_at: null, tools: [] } });
    const rows = buildReadiness({ ...ok, posture: { data: p } });
    expect(row(rows, 'security_exceptions').status).toBe('unknown');
    expect(row(rows, 'last_scan').status).toBe('unknown');
  });
  it('shows an earlier answer as the last known state when a refresh fails, and a loading answer as still being read', () => {
    expect(row(buildReadiness({ ...ok, health: { data: health(), isError: true } }), 'platform').status).toBe('ready');
    expect(row(buildReadiness({ ...ok, health: { data: null, isLoading: true } }), 'platform').detail).toMatch(/Still reading/);
  });
  it('lists what no API reports, so the gap is visible', () => {
    expect(NOT_REPORTED_BY_ANY_API).toContain('Backups and restore drills');
  });
});

describe.skipIf(!have)('release readiness on the real API examples (detector summary, AI agent safety)', () => {
  it('counts unproven detectors by category from the real summary and never calls them proven', () => {
    const summary = real<ProtectionSummary>('GET /v1/protection/summary');
    const rows = buildReadiness({ health: { data: health() }, posture: { data: posture() }, summary: { data: summary }, safety: { data: real<AiAgentSafety>('GET /v1/protection/ai-agent-safety') } });
    const notYet = summary.categories.reduce((n, c) => n + c.proof.not_yet_proven, 0);
    expect(row(rows, 'detector_proof').status).toBe(notYet > 0 ? 'attention' : 'ready');
    if (notYet > 0) expect(row(rows, 'detector_proof').detail).toContain(`${notYet} of`);
  });
  it('the real example has one guardrail off and a connected collector: the guardrail needs attention, the collector is ready', () => {
    const safety = real<AiAgentSafety>('GET /v1/protection/ai-agent-safety');
    const rows = buildReadiness({ health: { data: health() }, posture: { data: posture() }, summary: { data: { categories: [], generated_at: '' } }, safety: { data: safety } });
    expect(row(rows, 'collector').status).toBe('ready');
    expect(row(rows, 'guardrails').status).toBe(safety.guardrails.some((g) => g.status !== 'enforced') ? 'attention' : 'ready');
  });
});
