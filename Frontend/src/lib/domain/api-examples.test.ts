import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { maskedKey, providerLabel, purposeLabel, PURPOSES, PROVIDER_ORDER, statusMeta } from './ai-format';
import {
  CATEGORIES, categoryInfo, categoryStatus, channelKindText, collectorSourceMeta, collectorView, configPatch, enabledText, groupBySeverity, guardrailMeta, isCategory,
  isScanActive, matchText, parseSeverity, proofMeta, proofText, scanStage, scanStatusMeta, scanSummaryLine, secondsText, settingFields, settingIssues, settingRangeText, settingValues,
  severityLabel, severityRank, SEVERITIES, type AiAgentSafety, type CollectorStatus, type Detector, type NotificationRule, type ProtectionSummary, type Scan,
} from './detectors';

/**
 * Pure console logic run on REAL API-shaped values: the committed OpenAPI response examples (Backend/api/triagepilot_api/core/openapi_response_examples.json, captured from the running API
 * by tests/contract/test_api_openapi_examples.py). Nothing here is invented: when the API's example changes, these tests see it. The file lives outside Frontend/, so the suite skips when it is absent
 * (for example when the console is built on its own).
 */
const FILE = path.resolve(process.cwd(), '../Backend/api/triagepilot_api/core/openapi_response_examples.json');
const have = existsSync(FILE);
const examples = have ? (JSON.parse(readFileSync(FILE, 'utf8')) as Record<string, { status: number; example: { data: unknown } }>) : {};
const data = <T,>(op: string): T => {
  const e = examples[op];
  if (!e) throw new Error(`the committed OpenAPI examples have no "${op}"`);
  return e.example.data as T;
};

describe.skipIf(!have)('protection summary (GET /v1/protection/summary example)', () => {
  const sum = () => data<ProtectionSummary>('GET /v1/protection/summary');
  it('every category the API names is one the console knows, with its plain title', () => {
    for (const c of sum().categories) {
      expect(isCategory(c.category), c.category).toBe(true);
      expect(categoryInfo(c.category)?.title).toBeTruthy();
    }
    expect(CATEGORIES.map((c) => c.id)).toEqual(expect.arrayContaining(sum().categories.map((c) => c.category)));
  });
  it('states, counts and proof wording follow the numbers and never say proven for an unproven detector', () => {
    const by = Object.fromEntries(sum().categories.map((c) => [c.category, c]));
    const intrusion = by.intrusion!;
    expect(enabledText(intrusion)).toBe(`${intrusion.detectors_enabled} of ${intrusion.detectors_total} detectors on`);
    expect(categoryStatus(intrusion).label).toBe(intrusion.detectors_enabled === intrusion.detectors_total ? 'On' : 'Partly on');
    expect(proofText(intrusion.proof)).toBe(`${intrusion.proof.proven} proven on real data, ${intrusion.proof.not_yet_proven} active, not yet proven`);
    for (const c of sum().categories) {
      const allProven = c.proof.proven > 0 && c.proof.not_yet_proven === 0;
      expect(proofMeta(allProven ? 'proven_real_data' : 'not_yet_proven').label).toBe(allProven ? 'Proven on real data' : 'Active, not yet proven');
      if (c.proof.not_yet_proven > 0) expect(proofText(c.proof)).toContain('not yet proven');
    }
  });
});

describe.skipIf(!have)('detectors (GET /v1/detectors example)', () => {
  const list = () => data<{ items: Detector[] }>('GET /v1/detectors').items;
  it('every detector setting is drawn as a field the form supports, and every _s setting says seconds', () => {
    for (const d of list()) {
      const { fields, unsupported } = settingFields(d.config_schema);
      for (const f of fields) {
        if (/_s$/.test(f.name)) {
          expect(f.unit, `${d.id}.${f.name}`).toBe('seconds');
          expect(settingRangeText(f), `${d.id}.${f.name}`).toMatch(/^Allowed: .* seconds \(/);
        }
      }
      // only list-valued settings are left for the API; nothing else may be unsupported
      for (const name of unsupported) expect(d.config_schema?.properties?.[name]?.type, `${d.id}.${name}`).toBe('array');
    }
  });
  it('repeat_after_s: shows the stored value, accepts 60 and 2592000, refuses 59 and 2592001, and sends only a change', () => {
    const d = list().find((x) => x.config_schema?.properties?.repeat_after_s)!;
    expect(d).toBeTruthy();
    const { fields } = settingFields(d.config_schema);
    const f = fields.find((x) => x.name === 'repeat_after_s')!;
    expect(f).toMatchObject({ kind: 'integer', unit: 'seconds', min: 60, max: 2592000 });
    const values = settingValues(fields, d.config);
    expect(values.repeat_after_s).toBe(String(d.config.repeat_after_s));
    expect(settingIssues(fields, { ...values, repeat_after_s: '60' })).toEqual({});
    expect(settingIssues(fields, { ...values, repeat_after_s: '2592000' })).toEqual({});
    expect(settingIssues(fields, { ...values, repeat_after_s: '59' })).toEqual({ repeat_after_s: 'At least 60.' });
    expect(settingIssues(fields, { ...values, repeat_after_s: '2592001' })).toEqual({ repeat_after_s: 'At most 2592000.' });
    expect(configPatch(fields, values, d.config)).toEqual({});
    expect(configPatch(fields, { ...values, repeat_after_s: '120' }, d.config)).toEqual({ repeat_after_s: 120 });
  });
  it('proof state wording matches the API: proven only for proven_real_data', () => {
    for (const d of list()) expect(proofMeta(d.proof_state).label).toBe(d.proof_state === 'proven_real_data' ? 'Proven on real data' : 'Active, not yet proven');
  });
});

describe.skipIf(!have)('AI agent safety (GET /v1/protection/ai-agent-safety example)', () => {
  const safety = () => data<AiAgentSafety>('GET /v1/protection/ai-agent-safety');
  it('guardrails: enforced is green, off is red, anything else is unknown', () => {
    for (const g of safety().guardrails) expect(guardrailMeta(g.status).label).toBe(g.status === 'enforced' ? 'Enforced' : 'Off');
    expect(guardrailMeta('something-new').label).toBe('Unknown');
  });
  it('the collector: the real connected and delivering block is healthy; each way it can go wrong is not', () => {
    const real = safety().collector as CollectorStatus;
    expect(collectorView(real).meta).toMatchObject({ label: 'Connected', tone: 'ok' });
    for (const x of real.sources) expect(collectorSourceMeta(x.state).tone).toBe('ok');
    expect(collectorView({ ...real, delivery: 'auth_failed' }).meta.tone).toBe('danger');
    expect(collectorView({ ...real, delivery: 'forbidden' }).meta.tone).toBe('danger');
    expect(collectorView({ ...real, status: 'never_seen', connected: false }).meta.label).toBe('No collector connected');
    expect(collectorView({ ...real, status: 'stale', connected: false }).meta.label).toBe('Went quiet');
    expect(collectorView({ ...real, delivery: 'retrying' }).meta.tone).toBe('warn');
    expect(collectorView({ ...real, sources: [{ ...real.sources[0]!, state: 'error', last_error: 'permission denied' }] }).meta.tone).toBe('warn');
    expect(collectorView({ ...real, delivery: null }).meta.label).toBe('Connected, delivery unknown');
    expect(collectorView(null).meta.label).toBe('Not reported'); // a missing block is never healthy
    expect(collectorView(null).note).toMatch(/Nothing is claimed/);
  });
});

describe.skipIf(!have)('scans (GET /v1/scans/{scan_id} example)', () => {
  it('a scan that is still running is active, in its stage, with no result line yet', () => {
    const scan = data<Scan>('GET /v1/scans/{scan_id}');
    expect(scan.status).toBe('scanning');
    expect(isScanActive(scan.status)).toBe(true);
    expect(scanStatusMeta(scan.status).label).toBe('Scanning files');
    expect(scanStage(scan.status)).toEqual({ step: 2, of: 3 });
    expect(scan.findings).toBeNull(); // "not finished" is not "no findings"
    expect(scanSummaryLine(scan.summary)).toBe('No findings'); // the page shows this line only for a completed scan
  });
  it('every status the console knows is either active or final, and an unknown one is never active', () => {
    for (const s of ['queued', 'fetching', 'scanning']) expect(isScanActive(s)).toBe(true);
    for (const s of ['completed', 'failed']) expect(isScanActive(s)).toBe(false);
    expect(isScanActive('exploded')).toBe(false);
    expect(scanStatusMeta('exploded').label).toBe('Unknown');
  });
});

describe.skipIf(!have)('notification rules (GET /v1/notification-rules example)', () => {
  it('describes the real rule in words and names its channel kind, and a removed channel says so', () => {
    const rule = data<{ items: NotificationRule[] }>('GET /v1/notification-rules').items[0]!;
    expect(matchText(rule.match)).toBe(`${rule.match.categories.map((c) => categoryInfo(c)?.title).join(' and ')}, high or worse`);
    expect(channelKindText(rule.channel_kind)).toBe('Webhook');
    expect(channelKindText(null)).toBe('Channel removed');
    expect(matchText({ categories: [], min_severity: 'critical', detector_ids: ['implant.c2_pipe'] })).toBe('Every category, critical only, 1 detector only');
  });
});

describe('severity (the five levels the API uses)', () => {
  it('ranks, labels and parses them, most severe first, and refuses an unknown one', () => {
    expect(SEVERITIES.map(severityRank)).toEqual([4, 3, 2, 1, 0]);
    expect(severityRank('nonsense')).toBe(-1);
    expect(severityLabel('informational')).toBe('Informational');
    expect(severityLabel('critical')).toBe('Critical');
    expect(parseSeverity('high')).toBe('high');
    expect(parseSeverity('HIGH')).toBeUndefined();
    expect(groupBySeverity([{ severity: 'low' }, { severity: 'critical' }, { severity: 'low' }, { severity: 'high' }]).map((g) => `${g.severity}:${g.items.length}`)).toEqual(['critical:1', 'high:1', 'low:2']);
  });
  it('turns seconds into whole units, largest first, at most two parts', () => {
    expect(secondsText(2592000)).toBe('30 days');
    expect(secondsText(90061)).toBe('1 day 1 hour');
    expect(secondsText(59)).toBe('59 seconds');
    expect(secondsText(-1)).toBe('');
  });
});

describe('AI provider labels (console wording for the provider, purpose and key status the API names)', () => {
  it('has a label for every provider in the order list and every purpose', () => {
    for (const p of PROVIDER_ORDER) expect(providerLabel[p], p).toBeTruthy();
    for (const p of PURPOSES) expect(purposeLabel[p].label, p).toBeTruthy();
    expect(providerLabel.anthropic).toBe('Claude');
  });
  it('never shows a key it does not have, and shows only the last four characters of one it has', () => {
    expect(maskedKey(null)).toBe('No key');
    expect(maskedKey('')).toBe('No key');
    expect(maskedKey('ab12')).toBe('•••• ab12');
    expect(statusMeta.not_configured.tone).toBe('neutral');
    expect(statusMeta.auth_failed.tone).toBe('danger');
    expect(statusMeta.ok.tone).toBe('ok');
  });
});
