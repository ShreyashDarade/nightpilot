import type { HuntFilters, HuntGroupBy, HuntParam, HuntQuery } from '@/api/types';

/** Contract bounds (api.md "Threat hunting"): window at most 30 days, at most 500 rows. */
export const MAX_WINDOW_DAYS = 30;
export const MAX_LIMIT = 500;
const DAY_MS = 86_400_000;

export const FILTER_KEYS = ['event_type', 'source', 'technique', 'host', 'user', 'ip', 'entity'] as const;
export type FilterKey = (typeof FILTER_KEYS)[number];

export const filterLabel: Record<FilterKey, string> = {
  event_type: 'Event type',
  source: 'Source',
  technique: 'ATT&CK technique',
  host: 'Host',
  user: 'User',
  ip: 'IP',
  entity: 'Any entity (exact)',
};

export const GROUP_BY: { id: HuntGroupBy; label: string }[] = [
  { id: 'none', label: 'No grouping' },
  { id: 'host', label: 'Host' },
  { id: 'user', label: 'User' },
  { id: 'ip', label: 'IP' },
  { id: 'technique', label: 'Technique' },
  { id: 'event_type', label: 'Event type' },
];

export type WindowPreset = '1h' | '24h' | '7d' | '30d' | 'custom';
export const WINDOW_PRESETS: { id: Exclude<WindowPreset, 'custom'>; label: string; ms: number }[] = [
  { id: '1h', label: 'Last hour', ms: 3_600_000 },
  { id: '24h', label: 'Last 24 hours', ms: DAY_MS },
  { id: '7d', label: 'Last 7 days', ms: 7 * DAY_MS },
  { id: '30d', label: 'Last 30 days', ms: 30 * DAY_MS },
];

export interface HuntForm {
  filters: Record<FilterKey, string>;
  text: string;
  preset: WindowPreset;
  /** datetime-local or ISO strings, used when preset is "custom" */
  customFrom: string;
  customTo: string;
  groupBy: HuntGroupBy;
  limit: number;
}

export const emptyForm = (): HuntForm => ({
  filters: { event_type: '', source: '', technique: '', host: '', user: '', ip: '', entity: '' },
  text: '',
  preset: '24h',
  customFrom: '',
  customTo: '',
  groupBy: 'none',
  limit: 200,
});

export type FormErrors = Partial<Record<'window' | 'limit' | 'scope', string>>;

/** Resolves the time window. Presets are relative to `now`; custom uses the two inputs. */
export function resolveWindow(form: Pick<HuntForm, 'preset' | 'customFrom' | 'customTo'>, now: number = Date.now()): { from: Date; to: Date } | null {
  if (form.preset !== 'custom') {
    const p = WINDOW_PRESETS.find((w) => w.id === form.preset);
    if (!p) return null;
    return { from: new Date(now - p.ms), to: new Date(now) };
  }
  const from = new Date(form.customFrom);
  const to = new Date(form.customTo);
  if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime())) return null;
  return { from, to };
}

/** Builds a contract-valid HuntQuery, or returns the validation errors. Never sends an invalid query. */
export function buildHuntQuery(form: HuntForm, now: number = Date.now()): { query: HuntQuery | null; errors: FormErrors } {
  const errors: FormErrors = {};
  const w = resolveWindow(form, now);
  if (!w) errors.window = 'Enter a valid start and end time.';
  else if (w.to.getTime() <= w.from.getTime()) errors.window = 'The end of the window must be after the start.';
  else if (w.to.getTime() - w.from.getTime() > MAX_WINDOW_DAYS * DAY_MS) errors.window = `The window can be at most ${MAX_WINDOW_DAYS} days.`;

  const limit = Math.trunc(Number(form.limit));
  if (!Number.isFinite(limit) || limit < 1 || limit > MAX_LIMIT) errors.limit = `Limit must be between 1 and ${MAX_LIMIT}.`;

  if (Object.keys(errors).length || !w) return { query: null, errors };

  const filters: HuntFilters = {};
  FILTER_KEYS.forEach((k) => {
    const v = form.filters[k]?.trim();
    filters[k] = v ? v : null;
  });
  const text = form.text.trim();
  return {
    query: { filters, text: text || null, window_from: w.from.toISOString(), window_to: w.to.toISOString(), group_by: form.groupBy, limit },
    errors,
  };
}

/** Number of structured filters set (the scope). Free text alone searches the whole window. */
export const scopeCount = (form: Pick<HuntForm, 'filters'>) => FILTER_KEYS.filter((k) => form.filters[k]?.trim()).length;

/** Loads an existing query (saved hunt, suggestion, history) back into the builder. */
export function formFromQuery(q: HuntQuery, windowRelative?: string | null): HuntForm {
  const f = emptyForm();
  FILTER_KEYS.forEach((k) => (f.filters[k] = q.filters[k] ?? ''));
  f.text = q.text ?? '';
  f.groupBy = q.group_by;
  f.limit = q.limit;
  const preset = WINDOW_PRESETS.find((p) => p.id === windowRelative);
  if (preset) f.preset = preset.id;
  else {
    const span = +new Date(q.window_to) - +new Date(q.window_from);
    const match = WINDOW_PRESETS.find((p) => Math.abs(p.ms - span) < 60_000);
    if (match) f.preset = match.id;
    else {
      f.preset = 'custom';
      f.customFrom = toLocalInput(q.window_from);
      f.customTo = toLocalInput(q.window_to);
    }
  }
  return f;
}

/** ISO -> value for <input type="datetime-local"> in the browser's local time. */
export function toLocalInput(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

const PARAM_RE = /\{\{\s*([a-zA-Z_][\w-]*)\s*\}\}/g;

/** `{{param}}` names referenced by a query's filter values or text, in first-seen order. */
export function extractParams(q: Pick<HuntQuery, 'filters' | 'text'>): string[] {
  const out: string[] = [];
  const scan = (s: string | null | undefined) => {
    if (!s) return;
    for (const m of s.matchAll(PARAM_RE)) if (m[1] && !out.includes(m[1])) out.push(m[1]);
  };
  FILTER_KEYS.forEach((k) => scan(q.filters[k]));
  scan(q.text);
  return out;
}

/** Keeps declared params, adds any newly referenced ones, drops ones no longer referenced. */
export function syncParams(declared: HuntParam[], referenced: string[]): HuntParam[] {
  return referenced.map((name) => declared.find((p) => p.name === name) ?? { name, description: '', default: null });
}

/** Client-side preview of substitution (the server performs the real one on execute). */
export function substituteParams(q: HuntQuery, values: Record<string, string>): HuntQuery {
  const sub = (s: string | null | undefined) => (s ? s.replace(PARAM_RE, (_m, n: string) => values[n] ?? `{{${n}}}`) : s ?? null);
  const filters: HuntFilters = {};
  FILTER_KEYS.forEach((k) => (filters[k] = sub(q.filters[k])));
  return { ...q, filters, text: sub(q.text) };
}

/** Short human summary of a query, for history rows and suggestions. */
export function describeQuery(q: HuntQuery): string {
  const parts = FILTER_KEYS.filter((k) => q.filters[k]).map((k) => `${k}=${q.filters[k]}`);
  if (q.text) parts.push(`text~"${q.text}"`);
  if (!parts.length) parts.push('all events');
  if (q.group_by !== 'none') parts.push(`by ${q.group_by}`);
  return parts.join(' · ');
}
