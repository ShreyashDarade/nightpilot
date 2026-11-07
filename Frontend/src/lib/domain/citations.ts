/**
 * Citation parsing for generated report text. The AI summary cites evidence ids (`[ev_acme_0069]`) or
 * metric / record keys (`[metrics.sla_breaches]`, `[metrics.top_techniques.0.name]`, `[case.status]`).
 * Each citation becomes a chip that links to the cited value or evidence.
 */

export type CitationKind = 'evidence' | 'metric' | 'ref';

export type Segment = { type: 'text'; text: string } | { type: 'cite'; key: string; kind: CitationKind };

/** `[key]` where key has no spaces; `[label](url)` markdown links are left as text. */
const CITE_RE = /\[([A-Za-z0-9_][A-Za-z0-9_.:\-]*)\](?!\()/g;

export function citationKind(key: string): CitationKind {
  if (/^ev_[A-Za-z0-9_\-]+$/.test(key)) return 'evidence';
  if (key.startsWith('metrics.')) return 'metric';
  return 'ref';
}

/** Splits one line of text into plain text and citation segments. Adjacent text is merged. */
export function parseCitations(text: string): Segment[] {
  const out: Segment[] = [];
  let last = 0;
  for (const m of text.matchAll(CITE_RE)) {
    const key = m[1]!;
    // A bare word in brackets with no dot/underscore/colon is ordinary prose (e.g. "[sic]"), not a citation.
    if (!/[._:]/.test(key)) continue;
    const at = m.index ?? 0;
    if (at > last) out.push({ type: 'text', text: text.slice(last, at) });
    out.push({ type: 'cite', key, kind: citationKind(key) });
    last = at + m[0].length;
  }
  if (last < text.length) out.push({ type: 'text', text: text.slice(last) });
  return out.reduce<Segment[]>((acc, s) => {
    const prev = acc[acc.length - 1];
    if (s.type === 'text' && prev?.type === 'text') prev.text += s.text;
    else acc.push({ ...s });
    return acc;
  }, []);
}

/** Every distinct citation key in a block of text, in order. */
export function citedKeys(text: string): string[] {
  const keys: string[] = [];
  text.split('\n').forEach((line) =>
    parseCitations(line).forEach((s) => {
      if (s.type === 'cite' && !keys.includes(s.key)) keys.push(s.key);
    }),
  );
  return keys;
}

/** Reads `metrics.a.b.0.c` from an object; undefined when the path does not exist. */
export function resolvePath(root: unknown, key: string): unknown {
  const path = key.replace(/^metrics\./, '').split('.');
  let cur: unknown = root;
  for (const p of path) {
    if (cur === null || cur === undefined) return undefined;
    if (Array.isArray(cur)) {
      const i = Number(p);
      cur = Number.isInteger(i) ? cur[i] : undefined;
    } else if (typeof cur === 'object') {
      cur = (cur as Record<string, unknown>)[p];
    } else return undefined;
  }
  return cur;
}

const UNIT: Record<string, number> = { minutes: 60, hours: 3600, days: 86_400 };

/**
 * Resolves a cited metric key against SocMetrics. The AI plane also cites unit-converted forms
 * (`time_to_triage_p50_minutes`, `time_to_close_p50_days`) that are not SocMetrics fields; those are
 * derived from the `_s` field they come from so the chip still points at a real value.
 */
export function resolveMetric(metrics: unknown, key: string): unknown {
  const direct = resolvePath(metrics, key);
  if (direct !== undefined) return direct;
  const m = /^(.*)_(minutes|hours|days)$/.exec(key);
  if (!m) return undefined;
  const base = resolvePath(metrics, `${m[1]}_s`);
  if (base === null) return null;
  return typeof base === 'number' ? Math.round((base / UNIT[m[2]!]!) * 100) / 100 : undefined;
}

export type MdBlock = { type: 'heading'; text: string } | { type: 'bullet'; text: string } | { type: 'para'; text: string };

/** Minimal, safe markdown subset for narrative sections: `#` headings, `-`/`*` bullets, paragraphs. No HTML. */
export function parseMarkdown(body: string): MdBlock[] {
  const blocks: MdBlock[] = [];
  for (const raw of body.split('\n')) {
    const line = raw.trimEnd();
    if (!line.trim()) continue;
    const h = /^#{1,6}\s+(.*)$/.exec(line);
    if (h) blocks.push({ type: 'heading', text: h[1]! });
    else if (/^\s*[-*]\s+/.test(line)) blocks.push({ type: 'bullet', text: line.replace(/^\s*[-*]\s+/, '') });
    else blocks.push({ type: 'para', text: line.trim() });
  }
  return blocks;
}
