import { describe, expect, it } from 'vitest';
import { NOT_REPORTED, checkStatusMeta, isReported, mfaLabel, reportedCount, summarizeChecks, summaryText, ttlLabel } from './security-posture';

describe('checkStatusMeta', () => {
  it('gives every known status a label an icon and a tone, so none is colour-only', () => {
    for (const s of ['pass', 'fail', 'warn', 'not_applicable']) {
      const m = checkStatusMeta(s);
      expect(m.label.length).toBeGreaterThan(0);
      expect(m.icon).toBeTruthy();
    }
    expect(checkStatusMeta('pass').label).toBe('Pass');
    expect(checkStatusMeta('fail').tone).toBe('danger');
    expect(checkStatusMeta('warn').label).toBe('Warning');
    expect(checkStatusMeta('not_applicable').label).toBe('Not applicable');
  });
  it('shows a status it does not know as text, never as a pass', () => {
    const m = checkStatusMeta('degraded_mode');
    expect(m.label).toBe('degraded mode');
    expect(m.tone).toBe('neutral');
    expect(checkStatusMeta('').label).toBe('Unknown');
  });
});

describe('summarizeChecks / summaryText', () => {
  it('counts each status and keeps unknown ones apart from pass', () => {
    const s = summarizeChecks([{ status: 'pass' }, { status: 'pass' }, { status: 'fail' }, { status: 'warn' }, { status: 'not_applicable' }, { status: 'new_status' }]);
    expect(s).toEqual({ total: 6, pass: 2, fail: 1, warn: 1, not_applicable: 1, other: 1 });
    expect(summaryText(s)).toBe('1 failing, 1 warning, 2 passing, 1 not applicable, 1 with an unrecognised status');
  });
  it('says nothing was reported for an empty list instead of "all passing"', () => {
    expect(summaryText(summarizeChecks([]))).toBe('No checks reported');
  });
  it('pluralises warnings and omits zero parts', () => {
    expect(summaryText(summarizeChecks([{ status: 'warn' }, { status: 'warn' }]))).toBe('2 warnings');
    expect(summaryText(summarizeChecks([{ status: 'pass' }]))).toBe('1 passing');
  });
});

describe('not_reported is never a number', () => {
  it('shows "Not reported" instead of zero when the source did not report', () => {
    expect(reportedCount('not_reported', 0)).toBe(NOT_REPORTED);
    expect(reportedCount('not_reported', 3)).toBe(NOT_REPORTED);
    expect(reportedCount(undefined, 0)).toBe(NOT_REPORTED);
    expect(reportedCount('reported', 0)).toBe('0');
    expect(reportedCount('reported', 7)).toBe('7');
  });
  it('treats only "reported" as reported', () => {
    expect(isReported('reported')).toBe(true);
    expect(isReported('not_reported')).toBe(false);
    expect(isReported('')).toBe(false);
  });
});

describe('mfaLabel', () => {
  it('says the identity provider owns MFA, never "enabled"', () => {
    expect(mfaLabel('delegated_to_idp')).toBe('Delegated to your identity provider');
    expect(mfaLabel('delegated_to_idp')).not.toMatch(/enabled|\bon\b/i);
  });
  it('shows an unknown state as text', () => {
    expect(mfaLabel('not_configured')).toBe('not configured');
  });
});

describe('ttlLabel', () => {
  it.each([
    [900, '15 minutes'],
    [60, '1 minute'],
    [3600, '1 hour'],
    [86_400, '1 day'],
    [7 * 86_400, '7 days'],
    [30 * 86_400, '30 days'],
    [90, '90 seconds'],
    [5400, '90 minutes'],
    [1, '1 second'],
  ])('%i s is %s', (s, out) => expect(ttlLabel(s)).toBe(out));
  it('shows a dash for a value that is not a duration', () => {
    expect(ttlLabel(Number.NaN)).toBe('—');
    expect(ttlLabel(-5)).toBe('—');
  });
});
