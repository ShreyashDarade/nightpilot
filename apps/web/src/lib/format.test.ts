import { describe, expect, it } from 'vitest';
import { dispositionLabel, durationShort, timeAgo, utc } from './format';

const NOW = Date.parse('2026-10-28T10:00:00Z');

describe('timeAgo', () => {
  it('shows freshness in the largest sensible unit', () => {
    expect(timeAgo('2026-10-28T09:59:58Z', NOW)).toBe('just now');
    expect(timeAgo('2026-10-28T09:59:10Z', NOW)).toBe('50s ago');
    expect(timeAgo('2026-10-28T09:56:00Z', NOW)).toBe('4m ago');
    expect(timeAgo('2026-10-28T07:00:00Z', NOW)).toBe('3h ago');
    expect(timeAgo('2026-10-26T10:00:00Z', NOW)).toBe('2d ago');
  });
  it('handles future and missing values', () => {
    expect(timeAgo('2026-10-28T10:15:00Z', NOW)).toBe('in 15m');
    expect(timeAgo(null, NOW)).toBe('—');
    expect(timeAgo('not-a-date', NOW)).toBe('—');
  });
});

describe('utc', () => {
  it('renders absolute UTC for hover titles', () => {
    expect(utc('2026-10-28T09:15:00.000Z')).toBe('2026-10-28 09:15:00 UTC');
    expect(utc(undefined)).toBe('');
  });
});

describe('durationShort', () => {
  it('formats seconds, minutes and hours', () => {
    expect(durationShort(42)).toBe('42s');
    expect(durationShort(125)).toBe('2m 5s');
    expect(durationShort(3 * 3600 + 120)).toBe('3h 2m');
  });
});

describe('dispositionLabel', () => {
  it('gives distinct, readable labels to closure reasons that start alike', () => {
    const a = dispositionLabel('closed:true_positive_malware_removed_user_retra');
    const b = dispositionLabel('closed:true_positive_contained_by_isolation_no');
    expect(a).toBe('Closed: true positive malware removed user retra…');
    expect(b).not.toBe(a);
    expect(new Set(['closed:true_positive_confirmed_compromise_host', 'closed:true_positive_contained_by_isolation_no', 'closed:benign_true_positive_authorized_it_chang'].map(dispositionLabel)).size).toBe(3);
  });
  it('keeps short keys whole and tells verdicts from closures', () => {
    expect(dispositionLabel('verdict:true_positive')).toBe('AI verdict: true positive');
    expect(dispositionLabel('closed:duplicate')).toBe('Closed: duplicate');
    expect(dispositionLabel('other_thing')).toBe('Other thing');
  });
});
