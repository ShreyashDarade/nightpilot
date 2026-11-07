import type { Connector } from '@/api/types';

/** What a connector's credentials and TLS settings are, read from what the API lists (references and summaries only, never a secret or a certificate). */
export type Level = 'ok' | 'warn' | 'bad' | 'info';
export interface CredentialRow {
  id: 'credential' | 'indexer' | 'tls' | 'ca' | 'last_error';
  label: string;
  value: string;
  level: Level;
  hint?: string;
}

const NEEDS_SECRET = new Set<Connector['type']>(['wazuh', 'elastic', 'wazuh_response', 'jira', 'servicenow', 'webhook_action']);
const SOON_DAYS = 30;

/** The API's CA summary: "certificate sha256:<hex> expires YYYY-MM-DD" (or "certificate (unreadable)"). */
export function parseCaSummary(s: string): { fingerprint: string | null; expires: string | null; unreadable: boolean } {
  const m = /^certificate sha256:([0-9a-f]+) expires (\d{4}-\d{2}-\d{2})$/.exec(s);
  if (!m) return { fingerprint: null, expires: null, unreadable: true };
  return { fingerprint: m[1]!, expires: m[2]!, unreadable: false };
}

const daysUntil = (isoDate: string, now: Date): number => Math.floor((Date.parse(`${isoDate}T23:59:59Z`) - now.getTime()) / 86_400_000);

const LAST_ERROR: Record<string, string> = {
  auth_failed: 'The last attempt was refused: the stored credential is wrong or expired.',
  tls_error: 'The last attempt failed the secure connection: check the certificate settings.',
  unreachable: 'The last attempt could not reach the server.',
  timeout: 'The last attempt timed out.',
  rate_limited: 'The server is limiting this connector.',
};

export function credentialRows(c: Connector, now: Date = new Date()): CredentialRow[] {
  const rows: CredentialRow[] = [];
  const needs = NEEDS_SECRET.has(c.type);
  rows.push(c.secret_ref
    ? { id: 'credential', label: 'Credential', value: 'Stored', level: 'ok', hint: 'In the secrets store. Its value is never shown.' }
    : { id: 'credential', label: 'Credential', value: 'Not set', level: needs ? 'warn' : 'info', hint: needs ? 'This connector type normally needs one.' : 'This connector type does not need one.' });
  if (c.type === 'wazuh_response') {
    rows.push(c.has_indexer_secret
      ? { id: 'indexer', label: 'Indexer credential', value: 'Stored', level: 'ok', hint: 'Used to confirm that Wazuh ran the command.' }
      : { id: 'indexer', label: 'Indexer credential', value: 'Not set', level: 'warn', hint: 'Without it an action can be sent but never confirmed.' });
  }
  const verify = c.config.verify_tls;
  rows.push(verify === false
    ? { id: 'tls', label: 'Certificate check', value: 'Off', level: 'bad', hint: 'The server’s certificate is not verified: anyone on the network path could impersonate it.' }
    : { id: 'tls', label: 'Certificate check', value: 'On', level: 'ok' });
  const ca = typeof c.config.ca_pem === 'string' ? c.config.ca_pem : null;
  if (ca) {
    const p = parseCaSummary(ca);
    if (p.unreadable) rows.push({ id: 'ca', label: 'Custom CA certificate', value: 'Unreadable', level: 'bad', hint: 'Upload it again.' });
    else {
      const d = daysUntil(p.expires!, now);
      const value = `Fingerprint ${p.fingerprint!.slice(0, 12)}…, ${d < 0 ? `expired ${p.expires}` : `expires ${p.expires}`}`;
      rows.push({ id: 'ca', label: 'Custom CA certificate', value, level: d < 0 ? 'bad' : d <= SOON_DAYS ? 'warn' : 'ok', hint: d < 0 ? 'Connections that rely on it will fail.' : d <= SOON_DAYS ? `Expires in ${d} day${d === 1 ? '' : 's'}.` : undefined });
    }
  } else rows.push({ id: 'ca', label: 'Custom CA certificate', value: 'None: uses the system trust store', level: 'info' });
  const err = c.health.last_error_category;
  if (err && c.health.status !== 'healthy') rows.push({ id: 'last_error', label: 'Last problem', value: LAST_ERROR[err] ?? `Last attempt failed (${err.replace(/_/g, ' ')}).`, level: 'bad' });
  return rows;
}
