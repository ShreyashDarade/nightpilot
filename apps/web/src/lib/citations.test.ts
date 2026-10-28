import { describe, expect, it } from 'vitest';
import { citationKind, citedKeys, parseCitations, parseMarkdown, resolveMetric, resolvePath } from './citations';

describe('report citation-chip parser', () => {
  it('splits metric citations out of text, keeping the prose', () => {
    expect(parseCitations('- Alerts ingested: 56 [metrics.alerts_ingested].')).toEqual([
      { type: 'text', text: '- Alerts ingested: 56 ' },
      { type: 'cite', key: 'metrics.alerts_ingested', kind: 'metric' },
      { type: 'text', text: '.' },
    ]);
  });

  it('handles adjacent citations, colons and array indexes in keys', () => {
    const segs = parseCitations('verdict 2 [metrics.dispositions.verdict:true_positive][metrics.top_techniques.0.name]');
    expect(segs.flatMap((s) => (s.type === 'cite' ? [s.key] : []))).toEqual(['metrics.dispositions.verdict:true_positive', 'metrics.top_techniques.0.name']);
  });

  it('classifies evidence ids, metric keys and record references', () => {
    expect(citationKind('ev_acme_0069')).toBe('evidence');
    expect(citationKind('ev_01M611N9JFJAVQPT66TMZNNS1Z')).toBe('evidence');
    expect(citationKind('metrics.sla_breaches')).toBe('metric');
    expect(citationKind('case.status')).toBe('ref');
    const segs = parseCitations('Evidence recorded: Successful login [ev_acme_0049]. Case status: open [case.status].');
    expect(segs.filter((s) => s.type === 'cite')).toEqual([
      { type: 'cite', key: 'ev_acme_0049', kind: 'evidence' },
      { type: 'cite', key: 'case.status', kind: 'ref' },
    ]);
  });

  it('leaves markdown links and ordinary bracketed words alone', () => {
    expect(parseCitations('see [the guide](https://example.test) and [sic]')).toEqual([{ type: 'text', text: 'see [the guide](https://example.test) and [sic]' }]);
    expect(parseCitations('no citations here')).toEqual([{ type: 'text', text: 'no citations here' }]);
  });

  it('collects distinct cited keys across lines', () => {
    expect(citedKeys('a [metrics.x]\nb [metrics.x][ev_1_2]\n')).toEqual(['metrics.x', 'ev_1_2']);
  });

  it('resolves cited metric paths, including arrays, and reports missing ones as undefined', () => {
    const m = { alerts_ingested: 56, alerts_by_priority: { critical: 5 }, top_techniques: [{ name: 'Brute Force' }], time_to_close_p50_s: null };
    expect(resolvePath(m, 'metrics.alerts_ingested')).toBe(56);
    expect(resolvePath(m, 'metrics.alerts_by_priority.critical')).toBe(5);
    expect(resolvePath(m, 'metrics.top_techniques.0.name')).toBe('Brute Force');
    expect(resolvePath(m, 'metrics.time_to_close_p50_s')).toBeNull();
    expect(resolvePath(m, 'metrics.nope.deeper')).toBeUndefined();
    expect(resolvePath(null, 'metrics.x')).toBeUndefined();
  });

  it('derives unit-converted metric citations (minutes/hours/days) from the _s field', () => {
    const m = { time_to_triage_p50_s: 2760, time_to_close_p50_s: null };
    expect(resolveMetric(m, 'metrics.time_to_triage_p50_minutes')).toBe(46);
    expect(resolveMetric(m, 'metrics.time_to_triage_p50_s')).toBe(2760);
    expect(resolveMetric(m, 'metrics.time_to_close_p50_days')).toBeNull();
    expect(resolveMetric(m, 'metrics.unknown_minutes')).toBeUndefined();
  });

  it('parses the narrative markdown subset and never treats HTML as markup', () => {
    expect(parseMarkdown('## Summary\n\n- one [metrics.a]\n* two\nplain <b>text</b>')).toEqual([
      { type: 'heading', text: 'Summary' },
      { type: 'bullet', text: 'one [metrics.a]' },
      { type: 'bullet', text: 'two' },
      { type: 'para', text: 'plain <b>text</b>' },
    ]);
  });
});
