const MIN = 60;
const HOUR = 3600;
const DAY = 86400;

/** "4m ago" style freshness. `now` is injectable for tests. */
export function timeAgo(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return '—';
  const diff = Math.round((now - new Date(iso).getTime()) / 1000);
  if (Number.isNaN(diff)) return '—';
  if (diff < -30) return `in ${durationShort(-diff)}`;
  if (diff < 10) return 'just now';
  if (diff < MIN) return `${diff}s ago`;
  if (diff < HOUR) return `${Math.floor(diff / MIN)}m ago`;
  if (diff < DAY) return `${Math.floor(diff / HOUR)}h ago`;
  return `${Math.floor(diff / DAY)}d ago`;
}

/** Absolute UTC for hover titles: 2026-10-28 09:15:00 UTC */
export function utc(iso: string | null | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, '') + ' UTC';
}

export function durationShort(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < MIN) return `${s}s`;
  if (s < HOUR) return `${Math.floor(s / MIN)}m ${s % MIN ? `${s % MIN}s` : ''}`.trim();
  if (s < DAY) return `${Math.floor(s / HOUR)}h ${Math.floor((s % HOUR) / MIN)}m`;
  return `${Math.floor(s / DAY)}d ${Math.floor((s % DAY) / HOUR)}h`;
}

export const pct = (v: number | null | undefined, digits = 0): string =>
  v === null || v === undefined ? '—' : `${(v * 100).toFixed(digits)}%`;

export const usd = (v: number | null | undefined): string => (v === null || v === undefined ? '—' : `$${v.toFixed(2)}`);

export const humanize = (s: string): string => s.replace(/[_.]/g, ' ').replace(/^\w/, (c) => c.toUpperCase());

export const shortHash = (h: string, n = 10): string => (h.length > n ? `${h.slice(0, n)}…` : h);

export const truncate = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/**
 * Readable label for a report disposition key: `verdict:true_positive` -> "AI verdict: true positive",
 * `closed:benign_true_positive_authorized_it_chang` -> "Closed: benign true positive authorized it chang…".
 * The API slugs closure reasons to 40 characters, so a slug that long is marked as cut off.
 */
export function dispositionLabel(key: string): string {
  const i = key.indexOf(':');
  const kind = i < 0 ? '' : key.slice(0, i);
  const rest = i < 0 ? key : key.slice(i + 1);
  const words = rest.replace(/_+/g, ' ').trim();
  const cut = rest.length >= 40 ? '…' : '';
  const text = words ? `${words}${cut}` : 'unspecified';
  if (kind === 'verdict') return `AI verdict: ${text}`;
  if (kind === 'closed') return `Closed: ${text}`;
  return humanize(key);
}
