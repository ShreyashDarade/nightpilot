import { describe, expect, it } from 'vitest';
import { MAX_LIMIT, MAX_WINDOW_DAYS, WINDOW_PRESETS, buildHuntQuery, describeQuery, emptyForm, extractParams, formFromQuery, resolveWindow, scopeCount, substituteParams, syncParams, type HuntForm } from './hunt-query';

const NOW = Date.parse('2026-10-28T12:00:00Z');
const DAY = 86_400_000;
const form = (patch: Partial<HuntForm> = {}): HuntForm => ({ ...emptyForm(), ...patch });

describe('hunt query builder', () => {
  it('produces a contract-valid HuntQuery from a preset window', () => {
    const f = form({ preset: '7d', groupBy: 'host', limit: 50 });
    f.filters.technique = ' T1059 ';
    f.filters.host = 'acme-ws-014';
    f.text = ' -EncodedCommand ';
    const { query, errors } = buildHuntQuery(f, NOW);
    expect(errors).toEqual({});
    expect(query).toEqual({
      filters: { event_type: null, source: null, technique: 'T1059', host: 'acme-ws-014', user: null, ip: null, entity: null },
      text: '-EncodedCommand',
      window_from: new Date(NOW - 7 * DAY).toISOString(),
      window_to: new Date(NOW).toISOString(),
      group_by: 'host',
      limit: 50,
    });
  });

  it('turns empty filters and empty text into null (scope, not wildcard strings)', () => {
    const { query } = buildHuntQuery(form(), NOW);
    expect(Object.values(query!.filters).every((v) => v === null)).toBe(true);
    expect(query!.text).toBeNull();
  });

  it('accepts exactly 30 days and rejects anything longer', () => {
    const ok = buildHuntQuery(form({ preset: 'custom', customFrom: '2026-09-28T12:00:00Z', customTo: '2026-10-28T12:00:00Z' }), NOW);
    expect(ok.errors).toEqual({});
    expect(+new Date(ok.query!.window_to) - +new Date(ok.query!.window_from)).toBe(30 * DAY);
    const tooLong = buildHuntQuery(form({ preset: 'custom', customFrom: '2026-09-28T11:59:00Z', customTo: '2026-10-28T12:00:00Z' }), NOW);
    expect(tooLong.query).toBeNull();
    expect(tooLong.errors.window).toMatch(/30 days/);
  });

  it('every preset stays within 30 days', () => {
    (['1h', '24h', '7d', '30d'] as const).forEach((preset) => {
      const { query } = buildHuntQuery(form({ preset }), NOW);
      expect(+new Date(query!.window_to) - +new Date(query!.window_from)).toBeLessThanOrEqual(30 * DAY);
    });
  });

  it('rejects an inverted or unparsable custom window', () => {
    expect(buildHuntQuery(form({ preset: 'custom', customFrom: '2026-10-28T12:00:00Z', customTo: '2026-10-27T12:00:00Z' }), NOW).errors.window).toMatch(/after the start/);
    expect(buildHuntQuery(form({ preset: 'custom', customFrom: '', customTo: '' }), NOW).errors.window).toBeTruthy();
  });

  it(`keeps limit within 1..${MAX_LIMIT}`, () => {
    expect(buildHuntQuery(form({ limit: 500 }), NOW).query?.limit).toBe(500);
    expect(buildHuntQuery(form({ limit: 1 }), NOW).query?.limit).toBe(1);
    expect(buildHuntQuery(form({ limit: 501 }), NOW).errors.limit).toBeTruthy();
    expect(buildHuntQuery(form({ limit: 0 }), NOW).errors.limit).toBeTruthy();
    expect(buildHuntQuery(form({ limit: Number.NaN }), NOW).query).toBeNull();
  });

  it('round-trips a saved query back into the builder', () => {
    const { query } = buildHuntQuery(form({ preset: '24h', groupBy: 'user', limit: 120 }), NOW);
    const back = formFromQuery(query!);
    expect(back.preset).toBe('24h');
    expect(back.groupBy).toBe('user');
    expect(back.limit).toBe(120);
    expect(formFromQuery(query!, '7d').preset).toBe('7d'); // window_relative wins
  });

  it('finds {{param}} references and substitutes values', () => {
    const f = form();
    f.filters.user = '{{user}}';
    f.text = 'host {{ host }} by {{user}}';
    const { query } = buildHuntQuery(f, NOW);
    expect(extractParams(query!)).toEqual(['user', 'host']);
    const sub = substituteParams(query!, { user: 'bob.smith', host: 'acme-ws-014' });
    expect(sub.filters.user).toBe('bob.smith');
    expect(sub.text).toBe('host acme-ws-014 by bob.smith');
    expect(syncParams([{ name: 'user', description: 'Account', default: 'bob' }, { name: 'gone', description: '' }], ['user', 'host'])).toEqual([
      { name: 'user', description: 'Account', default: 'bob' },
      { name: 'host', description: '', default: null },
    ]);
  });
});

describe('hunt window, scope and description (what the hunting page tells the user)', () => {
  it('a preset window ends now and starts that long ago; no preset is longer than the 30 days the API allows', () => {
    const w = resolveWindow({ preset: '24h', customFrom: '', customTo: '' }, NOW)!;
    expect(+w.to).toBe(NOW);
    expect(+w.to - +w.from).toBe(DAY);
    for (const p of WINDOW_PRESETS) expect(p.ms).toBeLessThanOrEqual(MAX_WINDOW_DAYS * DAY);
  });
  it('a custom window uses the two inputs, and a missing or broken one gives no window instead of a guess', () => {
    const w = resolveWindow({ preset: 'custom', customFrom: '2026-10-01T00:00:00Z', customTo: '2026-10-02T00:00:00Z' }, NOW)!;
    expect(+w.to - +w.from).toBe(DAY);
    expect(resolveWindow({ preset: 'custom', customFrom: '', customTo: '2026-10-02T00:00:00Z' }, NOW)).toBeNull();
    expect(resolveWindow({ preset: 'custom', customFrom: 'yesterday', customTo: 'today' }, NOW)).toBeNull();
  });
  it('counts only filters that hold text, and describes a query in the words the user typed', () => {
    const f = form();
    expect(scopeCount(f)).toBe(0);
    f.filters.host = ' acme-ws-014 ';
    f.filters.user = '   ';
    expect(scopeCount(f)).toBe(1);
    const { query } = buildHuntQuery({ ...f, text: 'powershell', groupBy: 'host', preset: '7d' }, NOW);
    expect(describeQuery(query!)).toBe('host=acme-ws-014 · text~"powershell" · by host');
    expect(describeQuery(buildHuntQuery(form({ preset: '1h' }), NOW).query!)).toBe('all events');
  });
});
