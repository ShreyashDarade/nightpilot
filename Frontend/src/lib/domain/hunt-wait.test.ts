import { describe, expect, it } from 'vitest';
import { huntWaitText, isHuntTimeGuard, narrowerWindows, suggestNarrowing } from './hunt-wait';

describe('what the page says while a hunt runs', () => {
  it('says it is running at first, with no number', () => {
    expect(huntWaitText(0)).toBe('Running the hunt…');
    expect(huntWaitText(4.9)).toBe('Running the hunt…');
  });

  it('says it is still running, and for how long, once it takes a while', () => {
    expect(huntWaitText(5)).toBe('Still running (5 s). Searching a large number of events can take a while.');
    expect(huntWaitText(19.9)).toContain('Still running (19 s)');
  });

  it('warns that it can take a minute and cannot be stopped when it is slow, and never offers to cancel', () => {
    const t = huntWaitText(42);
    expect(t).toContain('Still running (42 s)');
    expect(t).toContain('up to a minute');
    expect(t).toContain('cannot be stopped once started');
    expect(t.toLowerCase()).not.toContain('cancel');
  });
});

describe('narrower windows after a hunt that did not finish', () => {
  const all = [{ id: '1h', label: 'Last hour', ms: 3_600_000 }, { id: '24h', label: 'Last 24 hours', ms: 86_400_000 }, { id: '7d', label: 'Last 7 days', ms: 604_800_000 }, { id: '30d', label: 'Last 30 days', ms: 2_592_000_000 }] as const;
  it('offers only windows shorter than the one that failed, longest first', () => {
    expect(narrowerWindows(all, 30 * 86_400_000).map((w) => w.id)).toEqual(['7d', '24h', '1h']);
    expect(narrowerWindows(all, 86_400_000).map((w) => w.id)).toEqual(['1h']);
    expect(narrowerWindows(all, 3_600_000)).toEqual([]);
  });
  it('offers the two shortest when the window length is not known', () => {
    expect(narrowerWindows(all, null).map((w) => w.id)).toEqual(['24h', '1h']);
  });
  it('treats the API time guard, a 504 and a 503 as worth narrowing, and nothing else', () => {
    expect(isHuntTimeGuard({ status: 422, code: 'HUNT_TOO_BROAD' })).toBe(true);
    expect(suggestNarrowing({ status: 504, code: 'HTTP_504' })).toBe(true);
    expect(suggestNarrowing({ status: 503, code: 'SERVICE_BUSY' })).toBe(true);
    expect(suggestNarrowing({ status: 400, code: 'VALIDATION' })).toBe(false);
    expect(suggestNarrowing(null)).toBe(false);
  });
});
