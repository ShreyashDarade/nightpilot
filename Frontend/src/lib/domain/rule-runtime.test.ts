import { describe, expect, it } from 'vitest';
import type { AlertDetection, RuleRuntime } from '@/api/types';
import { ruleAuthorLine, DETECTION_SOURCES, DISABLE_REASON_MAX, DISABLE_REASON_MIN, detectedByText, detectionSourceLabel, hitsText, noisyText, parseDetectionSource, percent, runtimeView, disableReasonIssue } from './rule-runtime';

const rt = (over: Partial<RuleRuntime> = {}): RuleRuntime => ({ status: 'active', reason: null, hits_24h: 0, evaluated_24h: 0, hit_rate_24h: null, last_hit_at: null, noisy: false, noisy_threshold: 0.2, ...over });

describe('rule runtime view', () => {
  it('only sends detection_source values the API accepts', () => {
    expect(parseDetectionSource('siem')).toBe('siem');
    expect(parseDetectionSource('triagepilot_rule')).toBe('triagepilot_rule');
    expect(parseDetectionSource('triagepilot_detector')).toBe('triagepilot_detector');
    expect(parseDetectionSource('SIEM')).toBeUndefined();
    expect(parseDetectionSource('')).toBeUndefined();
    expect(parseDetectionSource(undefined)).toBeUndefined();
    expect(detectionSourceLabel('triagepilot_rule')).toBe('TriagePilot rule');
  });

  it('says which rule detected an alert', () => {
    expect(detectedByText({ rule_title: 'Suspicious PowerShell download', rule_version: 3 })).toBe('Detected by rule Suspicious PowerShell download (v3)');
  });

  it('formats percentages without rounding a small rate to zero', () => {
    expect(percent(0.2)).toBe('20%');
    expect(percent(0.0312)).toBe('3.1%');
    expect(percent(0.0004)).toBe('<0.1%');
    expect(percent(0)).toBe('0%');
    expect(percent(0.456)).toBe('46%');
    expect(percent(null)).toBe('—');
    expect(percent(Number.NaN)).toBe('—');
  });

  it('shows nothing when the API reports no runtime block', () => {
    expect(runtimeView({ status: 'production', runtime: undefined })).toBeNull();
    expect(runtimeView({ status: 'production', runtime: null })).toBeNull();
  });

  it('a production rule that did not load is promoted but not running, with the engine reason', () => {
    const v = runtimeView({ status: 'production', runtime: rt({ status: 'not_loaded', reason: 'unsupported modifier: windash' }) })!;
    expect(v.label).toBe('Promoted but not running');
    expect(v.tone).toBe('danger');
    expect(v.note).toBe('unsupported modifier: windash');
    expect(runtimeView({ status: 'production', runtime: rt({ status: 'not_loaded', reason: null }) })!.note).toMatch(/detects nothing/);
  });

  it('labels active and non-production rules', () => {
    expect(runtimeView({ status: 'production', runtime: rt() })).toEqual({ label: 'Running', tone: 'ok' });
    expect(runtimeView({ status: 'draft', runtime: rt({ status: 'inactive' }) })!.label).toBe('Not in production');
    expect(runtimeView({ status: 'disabled', runtime: rt({ status: 'inactive' }) })!.label).toBe('Switched off');
    expect(runtimeView({ status: 'production', runtime: rt({ status: 'inactive' }) })!.label).toBe('Not running');
  });

  it('describes hits and the hit rate', () => {
    expect(hitsText(rt({ hits_24h: 12, evaluated_24h: 340, hit_rate_24h: 12 / 340 }))).toBe('12 hits in 340 events (3.5%)');
    expect(hitsText(rt({ hits_24h: 1, evaluated_24h: 1, hit_rate_24h: 1 }))).toBe('1 hit in 1 event (100%)');
    expect(hitsText(rt())).toMatch(/No events of this log source/);
  });

  it('the noisy text states the flag is not a switch-off', () => {
    const t = noisyText({ hit_rate_24h: 0.35, noisy_threshold: 0.2 });
    expect(t).toContain('35%');
    expect(t).toContain('above 20%');
    expect(t).toMatch(/still running/);
  });

  it('checks the reason for switching a rule off against the API limits', () => {
    expect(disableReasonIssue('too short')).toMatch(/at least 10/);
    expect(disableReasonIssue('   padded    ')).toMatch(/at least 10/);
    expect(disableReasonIssue('Matches every admin logon: noisy, switched off pending review')).toBeNull();
    expect(disableReasonIssue('x'.repeat(501))).toMatch(/At most 500/);
    expect(disableReasonIssue('x'.repeat(500))).toBeNull();
  });
});

describe('rule-runtime constants', () => {
  it('lists the three detection sources, each parsed back from its own value and refused otherwise', () => {
    expect(DETECTION_SOURCES.map((s) => s.value)).toEqual(['siem', 'triagepilot_rule', 'triagepilot_detector']);
    for (const s of DETECTION_SOURCES) expect(parseDetectionSource(s.value)).toBe(s.value);
    expect(parseDetectionSource('SIEM')).toBeUndefined();
    expect(parseDetectionSource(undefined)).toBeUndefined();
  });
  it('the reason limits are 10 to 500 characters as the API counts them, in code points', () => {
    expect([DISABLE_REASON_MIN, DISABLE_REASON_MAX]).toEqual([10, 500]);
    expect(disableReasonIssue('x'.repeat(DISABLE_REASON_MAX))).toBeNull();
    expect(disableReasonIssue('x'.repeat(DISABLE_REASON_MAX + 1))).toMatch(/At most 500/);
    expect(disableReasonIssue('😀'.repeat(DISABLE_REASON_MIN))).toBeNull(); // 10 characters, 20 UTF-16 units
  });
});

describe('the rule author kept with an alert (Sigma DRL 1.1)', () => {
  // the real example the API reported for a real SigmaHQ rule and a real Sysmon event through real ingest
  const real: AlertDetection = {
    kind: 'sigma', source: 'triagepilot_rule', rule_id: 'rule_01M6X3EXAMPLE', sigma_id: '48a61b29-389f-4032-b317-b30de6b95314', rule_version: 1, rule_title: 'Suspicious Plink Port Forwarding',
    level: 'high', runtime_version: 'rule-runtime-1', rule_author: 'Florian Roth (Nextron Systems)', rule_license: null,
  };
  it('shows the author whenever there is one, and the licence only when the rule states it', () => {
    expect(ruleAuthorLine(real)).toBe('Rule by Florian Roth (Nextron Systems) (Sigma)');
    expect(ruleAuthorLine({ ...real, rule_license: 'DRL 1.1' })).toBe('Rule by Florian Roth (Nextron Systems) (Sigma, DRL 1.1)');
  });
  it('shows no line without an author, and nothing for an older answer that lacks the fields', () => {
    expect(ruleAuthorLine({ rule_author: null, rule_license: 'DRL 1.1' })).toBeNull();
    expect(ruleAuthorLine({ rule_author: '   ', rule_license: null })).toBeNull();
    expect(ruleAuthorLine({})).toBeNull();
  });
});
