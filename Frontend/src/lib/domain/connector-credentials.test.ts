import { describe, expect, it } from 'vitest';
import type { Connector } from '@/api/types';
import { credentialRows, parseCaSummary } from './connector-credentials';

const NOW = new Date('2026-11-07T12:00:00Z');
const base: Connector = { id: 'con_1', tenant_id: 't', type: 'wazuh_response', name: 'W', secret_ref: 'sec/con_1', config: {}, config_version: 1, paused: false, health: { status: 'healthy', events_24h: 0 }, has_indexer_secret: true };
const row = (c: Connector, id: string) => credentialRows(c, NOW).find((r) => r.id === id);

describe('connector credentials and TLS', () => {
  it('parses the API summary of a CA bundle', () => {
    expect(parseCaSummary('certificate sha256:abcdef0123 expires 2027-01-31')).toEqual({ fingerprint: 'abcdef0123', expires: '2027-01-31', unreadable: false });
    expect(parseCaSummary('certificate (unreadable)').unreadable).toBe(true);
  });
  it('says stored and never shows a value', () => {
    expect(row(base, 'credential')).toMatchObject({ value: 'Stored', level: 'ok' });
    expect(row(base, 'indexer')).toMatchObject({ value: 'Stored', level: 'ok' });
  });
  it('a Wazuh response connector without the indexer credential is a warning: it cannot confirm', () => {
    expect(row({ ...base, has_indexer_secret: false }, 'indexer')).toMatchObject({ value: 'Not set', level: 'warn' });
    expect(row({ ...base, type: 'webhook' }, 'indexer')).toBeUndefined();
  });
  it('a missing credential is a warning only for types that need one', () => {
    expect(row({ ...base, secret_ref: null }, 'credential')?.level).toBe('warn');
    expect(row({ ...base, type: 'webhook', secret_ref: null }, 'credential')?.level).toBe('info');
  });
  it('turning certificate verification off is shown as bad', () => {
    expect(row({ ...base, config: { verify_tls: false } }, 'tls')).toMatchObject({ value: 'Off', level: 'bad' });
    expect(row({ ...base, config: {} }, 'tls')).toMatchObject({ value: 'On', level: 'ok' });
  });
  it('a CA that expires soon is a warning and an expired one is bad', () => {
    expect(row({ ...base, config: { ca_pem: 'certificate sha256:aaaaaaaaaaaaaaaaaaaa expires 2026-11-20' } }, 'ca')).toMatchObject({ level: 'warn' });
    expect(row({ ...base, config: { ca_pem: 'certificate sha256:aaaaaaaaaaaaaaaaaaaa expires 2026-10-01' } }, 'ca')).toMatchObject({ level: 'bad' });
    expect(row({ ...base, config: { ca_pem: 'certificate sha256:aaaaaaaaaaaaaaaaaaaa expires 2028-01-01' } }, 'ca')).toMatchObject({ level: 'ok' });
    expect(row({ ...base, config: { ca_pem: 'certificate (unreadable)' } }, 'ca')).toMatchObject({ value: 'Unreadable', level: 'bad' });
    expect(row(base, 'ca')?.level).toBe('info');
  });
  it('shows the last problem only while the connector is not healthy', () => {
    expect(row({ ...base, health: { status: 'failing', last_error_category: 'auth_failed', events_24h: 0 } }, 'last_error')?.value).toMatch(/credential is wrong/);
    expect(row({ ...base, health: { status: 'healthy', last_error_category: 'auth_failed', events_24h: 0 } }, 'last_error')).toBeUndefined();
  });
});
