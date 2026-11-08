import { describe, expect, it } from 'vitest';
import {
  scanKindText, archiveIssue, categoryStatus, collectorSourceLabel, collectorSourceMeta, collectorView, configPatch, enabledText, groupBySeverity, groupScanFindings, guardrailMeta, isScanActive, matchText, parseCategory, proofMeta, proofText, reasonIssue, repoUrlIssue, scanStage,
  scanSummaryLine, secondsText, settingRangeText, settingValueText, severityCounts, settingFields, settingIssues, settingValues, splitList, thresholdLines, type CollectorStatus, type SettingField, type ScanFinding,
} from './detectors';

const sf = (file: string, severity: ScanFinding['severity'], line: number | null = 1): ScanFinding => ({ rule_id: 'r', kind: 'install_hook', severity, file, line, snippet: 's', explanation: 'e', package: null });

describe('proof and status wording', () => {
  it('says proven only for a proven detector; everything else is amber or unknown', () => {
    expect(proofMeta('proven_real_data')).toMatchObject({ label: 'Proven on real data', tone: 'ok' });
    expect(proofMeta('not_yet_proven')).toMatchObject({ label: 'Active, not yet proven', tone: 'warn' });
    expect(proofMeta('whatever')).toMatchObject({ label: 'Unknown', tone: 'neutral' });
  });
  it('a category with every detector off is Off, not quietly fine', () => {
    expect(categoryStatus({ detectors_total: 3, detectors_enabled: 0 })).toMatchObject({ label: 'Off', tone: 'danger' });
    expect(categoryStatus({ detectors_total: 3, detectors_enabled: 2 })).toMatchObject({ label: 'Partly on', tone: 'warn', text: '1 of 3 detectors are switched off.' });
    expect(categoryStatus({ detectors_total: 3, detectors_enabled: 3 })).toMatchObject({ label: 'On', tone: 'ok' });
    expect(categoryStatus({ detectors_total: 0, detectors_enabled: 0 }).label).toBe('No detectors');
    expect(enabledText({ detectors_total: 1, detectors_enabled: 1 })).toBe('1 of 1 detector on');
  });
  it('words the proof counts without calling an unproven detector proven', () => {
    expect(proofText({ proven: 1, not_yet_proven: 2 })).toBe('1 proven on real data, 2 active, not yet proven');
    expect(proofText({ proven: 0, not_yet_proven: 3 })).toBe('3 active, not yet proven');
    expect(proofText({ proven: 0, not_yet_proven: 0 })).toBe('No detectors to prove');
  });
  it('only accepts the four categories', () => {
    expect(parseCategory('implant')).toBe('implant');
    expect(parseCategory('nope')).toBeUndefined();
  });
});

describe('findings and severity', () => {
  it('groups by severity, most severe first, leaving out empty groups', () => {
    const g = groupBySeverity([{ severity: 'low', n: 1 }, { severity: 'critical', n: 2 }, { severity: 'low', n: 3 }]);
    expect(g.map((x) => [x.severity, x.items.length])).toEqual([['critical', 1], ['low', 2]]);
    expect(severityCounts([{ severity: 'high' }, { severity: 'high' }, { severity: 'low' }])).toEqual({ high: 2, low: 1 });
  });
  it('shows the threshold in plain lines', () => {
    expect(thresholdLines({ distinct_commands: 9, window_s: 300 })).toEqual(['distinct commands: 9', 'window s: 300']);
    expect(thresholdLines(null)).toEqual([]);
  });
});

describe('repository scan', () => {
  it('words every scan finding kind, informational ones included', () => {
    expect(scanKindText('manifest')).toMatch(/for information/);
    expect(scanKindText('repository')).toMatch(/for information/);
    expect(scanKindText('install_hook')).toBe('Script that runs on install');
  });
  it('does not call a finding "for information" when its severity says otherwise (SC-REPO-004 is a medium coverage gap)', () => {
    expect(scanKindText('repository', 'informational')).toMatch(/for information/);
    expect(scanKindText('repository', 'info')).toMatch(/for information/);
    expect(scanKindText('repository', 'medium')).toBe('This scan did not check everything');
    expect(scanKindText('repository', 'low')).not.toMatch(/for information/);
    expect(scanKindText('manifest', 'high')).toBe('Package list problem');
    expect(scanKindText('manifest', 'informational')).toMatch(/for information/);
    expect(scanKindText('install_hook', 'medium')).toBe('Script that runs on install');
  });
  it('knows which statuses are still running', () => {
    expect(['queued', 'fetching', 'scanning'].every(isScanActive)).toBe(true);
    expect(isScanActive('completed')).toBe(false);
    expect(isScanActive('failed')).toBe(false);
    expect(isScanActive('mystery')).toBe(false);
    expect(scanStage('scanning')).toEqual({ step: 2, of: 3 });
  });
  it('summarises a scan without inventing findings', () => {
    expect(scanSummaryLine({ critical: 2, high: 1, low: 0 })).toBe('2 critical, 1 high');
    expect(scanSummaryLine({})).toBe('No findings');
    expect(scanSummaryLine(null)).toBe('No findings');
  });
  it('groups results by file, worst file first, worst finding first inside a file', () => {
    const g = groupScanFindings([sf('b.js', 'low', 3), sf('a.json', 'high', 9), sf('b.js', 'critical', 7), sf('a.json', 'high', 2)]);
    expect(g.map((x) => [x.file, x.worst])).toEqual([['b.js', 'critical'], ['a.json', 'high']]);
    expect(g[1]!.items.map((i) => i.line)).toEqual([2, 9]);
  });
  it('accepts only an https repository address without credentials', () => {
    expect(repoUrlIssue('https://github.com/acme/app.git')).toBeNull();
    expect(repoUrlIssue('')).toMatch(/Enter/);
    expect(repoUrlIssue('git@github.com:acme/app.git')).toMatch(/not a web address/);
    expect(repoUrlIssue('http://github.com/acme/app')).toMatch(/https/);
    expect(repoUrlIssue('https://user:pw@github.com/acme/app')).toMatch(/user name/);
    expect(repoUrlIssue('https://localhost/x')).toMatch(/host name/);
    expect(archiveIssue('code.zip')).toBeNull();
    expect(archiveIssue('code.tar.gz')).toBeNull();
    expect(archiveIssue('code.tar')).toBeNull();
    expect(repoUrlIssue('https://github.com:8443/a/b')).toMatch(/without a port/);
    expect(repoUrlIssue('https://github.com/a/b?x=1')).toMatch(/without a port/);
    expect(archiveIssue('code.exe')).toMatch(/\.zip/);
  });
});

describe('detector settings', () => {
  const schema = { type: 'object', properties: { threshold: { type: 'integer', title: 'distinct commands', minimum: 3, maximum: 50, description: 'How many.' }, window_s: { type: 'number' }, strict: { type: 'boolean' }, mode: { enum: ['a', 'b'] }, tags: { type: 'array' } } };
  it('draws the simple types and lists the rest as unsupported', () => {
    const { fields, unsupported } = settingFields(schema);
    expect(fields.map((f) => `${f.name}:${f.kind}`)).toEqual(['threshold:integer', 'window_s:number', 'strict:boolean', 'mode:select']);
    expect(fields[0]).toMatchObject({ label: 'Distinct commands', min: 3, max: 50, help: 'How many.' });
    expect(unsupported).toEqual(['tags']);
    expect(settingFields(null)).toEqual({ fields: [], unsupported: [] });
  });
  it('says "seconds" for a _s field, shows its range and the typed value as a time (repeat_after_s)', () => {
    const repeat = { type: 'object', properties: { repeat_after_s: { type: 'integer', minimum: 60, maximum: 2592000, description: 'After a finding, the same behaviour is reported again only once this many seconds of event time have passed (at most 30 days)' }, threshold: { type: 'integer', minimum: 3, maximum: 50 } } };
    const { fields } = settingFields(repeat);
    const [rep, thr] = fields as [SettingField, SettingField];
    expect(rep).toMatchObject({ name: 'repeat_after_s', kind: 'integer', unit: 'seconds', label: 'Repeat after', min: 60, max: 2592000 });
    expect(thr.unit).toBeUndefined();
    expect(settingRangeText(rep)).toBe('Allowed: 60 to 2,592,000 seconds (1 minute to 30 days).');
    expect(settingRangeText(thr)).toBe('Allowed: 3 to 50.');
    expect(settingValueText(rep, '86400')).toBe('= 1 day');
    expect(settingValueText(rep, '3600')).toBe('= 1 hour');
    expect(settingValueText(rep, '5400')).toBe('= 1 hour 30 minutes');
    expect(settingValueText(rep, '')).toBe('');
    expect(settingValueText(rep, 'abc')).toBe('');
    expect(settingValueText(thr, '10')).toBe('');
    expect(settingIssues(fields, { repeat_after_s: '59' })).toEqual({ repeat_after_s: 'At least 60.' });
    expect(settingIssues(fields, { repeat_after_s: '2592001' })).toEqual({ repeat_after_s: 'At most 2592000.' });
    expect(secondsText(90)).toBe('1 minute 30 seconds');
    expect(secondsText(0)).toBe('0 seconds');
  });
  it('checks numbers against the schema limits before the request', () => {
    const { fields } = settingFields(schema);
    expect(settingIssues(fields, { threshold: '2' })).toEqual({ threshold: 'At least 3.' });
    expect(settingIssues(fields, { threshold: '51' })).toEqual({ threshold: 'At most 50.' });
    expect(settingIssues(fields, { threshold: '4.5' })).toEqual({ threshold: 'A whole number.' });
    expect(settingIssues(fields, { threshold: '' })).toEqual({});
    expect(settingIssues(fields, { threshold: '10', window_s: 'x' })).toEqual({ window_s: 'A number.' });
  });
  it('sends only what changed, typed, and never an emptied field', () => {
    const { fields } = settingFields(schema);
    const current = { threshold: 9, window_s: 300, strict: false, mode: 'a' };
    expect(settingValues(fields, current)).toEqual({ threshold: '9', window_s: '300', strict: 'false', mode: 'a' });
    expect(configPatch(fields, { threshold: '12', window_s: '300', strict: 'true', mode: 'a' }, current)).toEqual({ threshold: 12, strict: true });
    expect(configPatch(fields, { threshold: '', window_s: '', strict: '', mode: '' }, current)).toEqual({});
  });
  it('requires a reason of at least ten characters', () => {
    expect(reasonIssue('short')).toMatch(/at least 10/);
    expect(reasonIssue('too noisy on the build servers')).toBeNull();
    expect(reasonIssue('x'.repeat(501))).toMatch(/At most 500/);
    expect(reasonIssue('x'.repeat(500))).toBeNull();
  });
});

describe('notification rules and agents', () => {
  it('words a rule in plain English', () => {
    expect(matchText({ categories: ['intrusion', 'ai_agent'], min_severity: 'high', detector_ids: [] })).toBe('Intrusion and Rogue AI agents, high or worse');
    expect(matchText({ categories: [], min_severity: 'informational', detector_ids: [] })).toBe('Every category, any severity');
    expect(matchText({ categories: ['implant'], min_severity: 'critical', detector_ids: ['beaconing'] })).toBe('Remote access trojan, critical only, 1 detector only');
  });
  it('marks a guardrail that is off, and an unknown one as unknown, never enforced', () => {
    expect(guardrailMeta('enforced').tone).toBe('ok');
    expect(guardrailMeta('off').tone).toBe('danger');
    expect(guardrailMeta('maybe').label).toBe('Unknown');
  });
  it('shows the collector green only when connected, delivering and no source failing; never healthy when unknown', () => {
    const base: CollectorStatus = { status: 'connected', connected: true, collector_id: 'c1', version: '1', last_seen_at: 't', last_event_at: 't', delivery: 'ok', queue_depth: 0, sources: [{ name: 'docker', state: 'ok', last_event_at: 't', events_total: 3, errors_total: 0, last_error: null }] };
    expect(collectorView(base).meta.tone).toBe('ok');
    expect(collectorView({ ...base, delivery: 'retrying' }).meta.tone).toBe('warn');
    expect(collectorView({ ...base, sources: [{ ...base.sources[0]!, state: 'error', last_error: 'stream_failed' }] }).meta.tone).toBe('warn');
    expect(collectorView({ ...base, status: 'stale', connected: false }).meta.tone).toBe('warn');
    expect(collectorView({ ...base, delivery: 'auth_failed' }).meta.tone).toBe('danger');
    expect(collectorView({ ...base, delivery: 'forbidden' }).meta.tone).toBe('danger');
    expect(collectorView({ ...base, delivery: null }).meta.tone).toBe('warn');
    expect(collectorView({ ...base, delivery: 'idle' }).meta.label).toBe('Connected, nothing delivered yet');
    const none = collectorView({ ...base, status: 'never_seen', connected: false, delivery: null, sources: [] });
    expect(none).toMatchObject({ meta: { label: 'No collector connected', tone: 'neutral' } });
    expect(none.note).toMatch(/only see agent actions that a collector delivers/);
    expect(collectorView(null).meta.tone).toBe('neutral');
    expect(collectorView(undefined).meta.label).toBe('Not reported');
    expect(collectorSourceLabel('docker')).toBe('Docker events');
    expect(collectorSourceLabel('egress_gateway')).toBe('Outbound connections (egress gateway log)');
    expect(collectorSourceLabel('x')).toBe('x');
    expect(collectorSourceMeta('error').tone).toBe('warn');
    expect(collectorSourceMeta('weird').label).toBe('Unknown');
  });
  it('splits a typed list without blanks or duplicates', () => {
    expect(splitList('read_alerts, search_knowledge,,read_alerts\n lookup ')).toEqual(['read_alerts', 'search_knowledge', 'lookup']);
  });
});
