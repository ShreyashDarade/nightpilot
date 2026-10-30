import { NETWORK_LABELS, type NetworkLabelEntry } from '@/api/types';

/**
 * Light client-side checks for tenant network labels (api.md "Network labels"). The server is the authority: these only
 * save a round trip, and any server 422 is shown as-is (see serverIssues). Limits mirror the API.
 */
export const MAX_ENTRIES = 200;
export const MAX_NOTE = 200;
/** widest accepted range: /16 for IPv4, /48 for IPv6 */
export const MIN_PREFIX = { 4: 16, 6: 48 } as const;

export const LABEL_TEXT: Record<string, string> = { shared_egress: 'Shared egress', authorized_scanner: 'Authorized scanner' };
export const LABEL_HINT: Record<string, string> = {
  shared_egress: 'Office NAT, VPN, SSO or proxy: many users share one address.',
  authorized_scanner: 'A vulnerability scanner or test tool you run on purpose.',
};
export const labelText = (l: string): string => LABEL_TEXT[l] ?? l;

export type Field = 'cidr' | 'label' | 'note' | 'expires_at';
export interface Draft {
  /** stable React key; the server never sees it */
  key: string;
  cidr: string;
  label: string;
  note: string;
  /** datetime-local value (browser local time), '' for none */
  expires: string;
  /** the ISO value the row loaded with, kept verbatim while the date is untouched */
  origIso: string | null;
}
export type RowIssues = Partial<Record<Field, string>>;

const pad = (n: number) => String(n).padStart(2, '0');
/** ISO instant to a datetime-local value in local time ('' when absent or invalid). */
export function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(+d)) return '';
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

let seq = 0;
export const newKey = () => `nl_${++seq}`;
export const blankDraft = (): Draft => ({ key: newKey(), cidr: '', label: 'shared_egress', note: '', expires: '', origIso: null });
export const toDraft = (e: NetworkLabelEntry): Draft => ({ key: newKey(), cidr: e.cidr, label: e.label, note: e.note ?? '', expires: toLocalInput(e.expires_at), origIso: e.expires_at ?? null });

/** The expiry to send: the original instant while the field is untouched (keeps its seconds), else the local value as ISO. */
export function expiresIso(d: Draft): string | null {
  if (!d.expires) return null;
  if (d.origIso && toLocalInput(d.origIso) === d.expires) return d.origIso;
  const t = new Date(d.expires);
  return Number.isNaN(+t) ? null : t.toISOString();
}

/** The PUT body entries, in row order. The whole list is replaced, so every row is sent. */
export const toEntries = (rows: Draft[]): NetworkLabelEntry[] =>
  rows.map((r) => ({ cidr: r.cidr.trim(), label: r.label, note: r.note.trim() || null, expires_at: expiresIso(r) }));

export const isExpired = (iso: string | null | undefined, now: number = Date.now()): boolean => !!iso && +new Date(iso) <= now;

/* ------------------------------------------------------------------ address parsing */
function parseV4(a: string): number[] | null {
  const parts = a.split('.');
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    out.push(Number(p));
  }
  return out;
}
function validV6(a: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(a) || !a.includes(':') || a.includes(':::')) return false;
  const dbl = a.split('::');
  if (dbl.length > 2) return false;
  const groups = a.replace('::', ':').split(':').filter((g) => g !== '');
  let count = 0;
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i]!;
    if (g.includes('.')) {
      if (i !== groups.length - 1 || !parseV4(g)) return false;
      count += 2;
    } else if (/^[0-9a-fA-F]{1,4}$/.test(g)) count += 1;
    else return false;
  }
  return dbl.length === 2 ? count < 8 : count === 8;
}

/** Why an address or CIDR is not acceptable, or null. Also checks the width limits. */
export function cidrIssue(raw: string): string | null {
  const v = raw.trim();
  if (!v) return 'Enter an IP address or CIDR range, for example 203.0.113.0/24.';
  const [addr, prefix, ...rest] = v.split('/');
  const bad = 'Not a valid IP address or CIDR range. Use for example 203.0.113.7, 203.0.113.0/24 or 2001:db8::/48.';
  if (rest.length || addr === undefined || (prefix !== undefined && !/^\d{1,3}$/.test(prefix))) return bad;
  const v4 = parseV4(addr);
  const version = v4 ? 4 : validV6(addr) ? 6 : null;
  if (!version) return bad;
  const bits = version === 4 ? 32 : 128;
  if (prefix !== undefined && Number(prefix) > bits) return bad;
  const len = prefix === undefined ? bits : Number(prefix);
  if (len < MIN_PREFIX[version]) return `Too wide: the widest range accepted is /${MIN_PREFIX[4]} for IPv4 and /${MIN_PREFIX[6]} for IPv6.`;
  return null;
}

/** Best-effort canonical key for duplicate detection (IPv4 is masked to its network; IPv6 is lower-cased). */
function cidrKey(raw: string): string {
  const v = raw.trim().toLowerCase();
  const [addr, prefix] = v.split('/');
  const v4 = addr ? parseV4(addr) : null;
  if (v4) {
    const len = prefix === undefined ? 32 : Number(prefix);
    let n = ((v4[0]! << 24) | (v4[1]! << 16) | (v4[2]! << 8) | v4[3]!) >>> 0;
    n = len === 0 ? 0 : (n & (0xffffffff << (32 - len))) >>> 0;
    return `${[n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')}/${len}`;
  }
  return prefix === undefined ? `${addr}/128` : v;
}

/* ------------------------------------------------------------------ whole-list validation */
export interface Validation {
  rows: Record<string, RowIssues>;
  list: string | null;
  count: number;
}

export function validate(rows: Draft[], now: number = Date.now(), attempted = false): Validation {
  const out: Record<string, RowIssues> = {};
  const set = (k: string, f: Field, m: string) => ((out[k] ??= {})[f] = m);
  const seen = new Map<string, string>();
  rows.forEach((r, i) => {
    // a freshly added blank row is not scolded until the user tries to save
    if (r.cidr.trim() || attempted) {
      const m = cidrIssue(r.cidr);
      if (m) set(r.key, 'cidr', m);
    }
    if (!(NETWORK_LABELS as readonly string[]).includes(r.label)) set(r.key, 'label', 'Choose Shared egress or Authorized scanner.');
    if (r.note.length > MAX_NOTE) set(r.key, 'note', `At most ${MAX_NOTE} characters.`);
    if (r.expires) {
      const t = new Date(r.expires);
      const iso = expiresIso(r);
      if (Number.isNaN(+t)) set(r.key, 'expires_at', 'Not a valid date and time.');
      else if ((iso ? +new Date(iso) : +t) <= now) set(r.key, 'expires_at', 'Must be in the future. Extend it or clear the date.');
    }
    if (!out[r.key]?.cidr && !out[r.key]?.label && r.cidr.trim()) {
      const k = `${cidrKey(r.cidr)}|${r.label}`;
      const first = seen.get(k);
      if (first) set(r.key, 'cidr', `Duplicate of row ${first}: the same address with the same label.`);
      else seen.set(k, String(i + 1));
    }
  });
  const list = rows.length > MAX_ENTRIES ? `At most ${MAX_ENTRIES} entries: remove ${rows.length - MAX_ENTRIES} to save.` : null;
  return { rows: out, list, count: Object.values(out).reduce((n, r) => n + Object.keys(r).length, 0) + (list ? 1 : 0) };
}

/* ------------------------------------------------------------------ server 422 */
export interface ServerIssues {
  /** by row index at submit time */
  rows: { index: number; field?: Field; message: string }[];
  /** anything that does not point at a row (shown verbatim) */
  list: string | null;
}

const FIELDS: Field[] = ['cidr', 'label', 'note', 'expires_at'];
const FIELD_NAME: Record<Field, string> = { cidr: 'Address', label: 'Label', note: 'Note', expires_at: 'Expiry' };
/**
 * Maps a 422 onto rows. The API's own messages look like `entries[3].cidr is too wide ...` (nothing is corrected
 * silently); FastAPI's schema errors arrive as details `{loc: ['body','entries','3','note'], msg}`.
 */
export function serverIssues(message: string, details: unknown[] = []): ServerIssues {
  const rows: ServerIssues['rows'] = [];
  const m = /^entries\[(\d+)\](?:\.(\w+))?\s*(.*)$/s.exec(message.trim());
  if (m) {
    const rest = m[3]?.trim() ?? '';
    const field = FIELDS.find((x) => x === m[2]);
    // keep the server's wording; only name the field in words ("Address is too wide ...", "Expiry must be in the future")
    const text = field ? `${FIELD_NAME[field]} ${rest}` : rest;
    rows.push({ index: Number(m[1]), field, message: text ? text.charAt(0).toUpperCase() + text.slice(1) : message });
    return { rows, list: null };
  }
  for (const d of details as { loc?: unknown[]; msg?: unknown }[]) {
    const loc = (d?.loc ?? []).map(String);
    const at = loc.indexOf('entries');
    const idx = at >= 0 ? Number(loc[at + 1]) : NaN;
    if (Number.isInteger(idx) && typeof d.msg === 'string') rows.push({ index: idx, field: FIELDS.find((x) => x === loc[at + 2]), message: d.msg });
  }
  return { rows, list: rows.length ? null : message };
}
