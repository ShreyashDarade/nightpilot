import type { IntelType } from '@/api/types';

export type DetectedType = IntelType | 'unknown';

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
// Compressed or full IPv6 (with an optional zone id); checked after stripping brackets.
const IPV6 = /^(([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(([0-9a-f]{1,4}:){0,7}[0-9a-f]{0,4})?::(([0-9a-f]{1,4}:){0,7}[0-9a-f]{1,4})?)(%[\w.]+)?$/i;
const HASH = /^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;
const CVE = /^CVE-\d{4}-\d{4,}$/i;
const TECHNIQUE = /^T\d{4}(\.\d{3})?$/i;
const URL_RE = /^(https?|hxxps?|ftp):\/\/\S+$/i;
const DOMAIN = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i;

/** Undo common defanging so `1.2.3[.]4` or `hxxp://evil[.]com` are recognised. */
export function refang(s: string): string {
  return s.trim().replace(/\[\.\]|\(\.\)|\{\.\}/g, '.').replace(/^hxxp/i, 'http').replace(/\[:\]/g, ':');
}

/** Detects the indicator type the same way an analyst would read it. Display aid only: the server decides. */
export function detectIocType(input: string): DetectedType {
  const s = refang(input);
  if (!s || /\s/.test(s)) return 'unknown';
  if (IPV4.test(s)) return 'ip';
  if (s.includes(':') && IPV6.test(s.replace(/^\[|\]$/g, ''))) return 'ip';
  if (CVE.test(s)) return 'cve';
  if (TECHNIQUE.test(s)) return 'technique';
  if (HASH.test(s)) return 'file_hash';
  if (URL_RE.test(s)) return 'url';
  if (DOMAIN.test(s)) return 'domain';
  return 'unknown';
}

export const iocTypeLabel: Record<DetectedType, string> = {
  ip: 'IP address',
  domain: 'Domain',
  url: 'URL',
  file_hash: 'File hash',
  cve: 'CVE',
  technique: 'ATT&CK technique',
  unknown: 'Unrecognised',
};

/** Hash algorithm by length, for display. */
export const hashAlgo = (h: string) => ({ 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' } as Record<number, string>)[h.length] ?? 'hash';
