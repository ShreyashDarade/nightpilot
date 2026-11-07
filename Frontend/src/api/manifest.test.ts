import { describe, expect, it } from 'vitest';
import { canBackfill, canPoll, clearedConfig, configErrors, configValues, normalizeManifest, typedConfig } from './hooks/admin';

// Shape served by the API's GET /v1/connector-types (trimmed).
const WAZUH = {
  type: 'wazuh', title: 'Wazuh', category: 'siem', description: 'Reads alerts from the Wazuh indexer.', capabilities: ['poll', 'backfill', 'push'],
  required_scopes: ['read on the wazuh-alerts-* index'], fields_collected: ['rule id'], egress_destinations: ['customer Wazuh indexer'], supported_versions: ['4.x'], supported_actions: [],
  licensing_note: 'GPLv2', known_limitations: ['read-only'], secret: { label: 'Indexer credentials', format: 'user:password' },
  config_fields: [
    { name: 'base_url', label: 'Wazuh indexer URL', type: 'url', required: true },
    { name: 'auth', label: 'Authentication', type: 'enum', required: false, default: 'basic', options: ['basic', 'bearer'] },
    { name: 'verify_tls', label: 'Verify TLS certificate', type: 'boolean', required: false, default: true },
    { name: 'poll_interval_s', label: 'Poll interval (seconds)', type: 'integer', required: false, default: 60, min: 15, max: 3600 },
  ],
};
const BRIDGE = { type: 'webhook_action', title: 'Bridge', category: 'response', capabilities: ['actions', 'callback'], supported_actions: ['isolate_host'], secret: null,
  config_fields: [{ name: 'supported_actions', label: 'Actions', type: 'multi', required: false, default: ['isolate_host'], options: ['isolate_host', 'block_ip'] }] };

// The webhook (push) manifest as the live API serves it: the signing secret is optional and says so in its label.
const WEBHOOK = { type: 'webhook', title: 'Webhook (push)', category: 'custom', capabilities: ['push'], secret: { label: 'Signing secret (optional)', format: 'a long random string' },
  config_fields: [{ name: 'sources', label: 'Sources covered by the signature', type: 'string', required: false }] };

describe('connector manifest normalisation', () => {
  it('a secret whose label says (optional) is not required, and the label loses the suffix', () => {
    const m = normalizeManifest(WEBHOOK);
    expect(m.secret).toEqual({ label: 'Signing secret', format: 'a long random string', required: false });
    expect(normalizeManifest(WAZUH).secret?.required).toBe(true);
  });
  it('maps the API shape to the wizard model', () => {
    const m = normalizeManifest(WAZUH);
    expect(m.name).toBe('Wazuh');
    expect(m.direction).toBe('intake');
    expect(m.egress_hosts).toEqual(['customer Wazuh indexer']);
    expect(m.secret).toEqual({ label: 'Indexer credentials', format: 'user:password', required: true });
    expect(m.config_fields.map((f) => f.kind)).toEqual(['url', 'select', 'boolean', 'number']);
    expect(canPoll(m, 'wazuh')).toBe(true);
    expect(canBackfill(m, 'wazuh')).toBe(true);
    const b = normalizeManifest(BRIDGE);
    expect(b.direction).toBe('action');
    expect(b.secret).toBeNull();
    expect(canBackfill(b, 'webhook_action')).toBe(false);
  });

  it('defaults, typed values and range checks', () => {
    const m = normalizeManifest(WAZUH);
    const v = configValues(m.config_fields);
    expect(v).toEqual({ base_url: '', auth: 'basic', verify_tls: 'true', poll_interval_s: '60' });
    expect(configErrors(m.config_fields, v)).toEqual({ base_url: 'Required.' });
    expect(configErrors(m.config_fields, { ...v, base_url: 'https://x', poll_interval_s: '5' })).toEqual({ poll_interval_s: 'At least 15.' });
    expect(typedConfig(m.config_fields, { ...v, base_url: 'https://x', verify_tls: 'false' })).toEqual({ base_url: 'https://x', auth: 'basic', verify_tls: false, poll_interval_s: 60 });
    const b = normalizeManifest(BRIDGE);
    expect(typedConfig(b.config_fields, { supported_actions: 'isolate_host,block_ip' })).toEqual({ supported_actions: ['isolate_host', 'block_ip'] });
  });

  it('sends null for a field the user emptied, so the merge-patch removes the stored value', () => {
    const fields = normalizeManifest(WAZUH).config_fields;
    const stored = { base_url: 'https://wazuh-indexer:9200', auth: 'basic', poll_interval_s: 60 };
    expect(clearedConfig(fields, { base_url: 'https://wazuh-indexer:9200', auth: '', verify_tls: '', poll_interval_s: '60' }, stored)).toEqual({ auth: null });
    expect(clearedConfig(fields, { base_url: 'https://x', auth: 'basic', poll_interval_s: '60' }, stored)).toEqual({});
    expect(clearedConfig(fields, { base_url: '', auth: '', poll_interval_s: '' }, { base_url: null })).toEqual({});
  });
});
