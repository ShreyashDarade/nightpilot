import { describe, expect, it } from 'vitest';
import { canRetryDelivery, deliveryTone, emailConfig, isTestDelivery } from './notifications-page';

describe('e-mail channel config', () => {
  const base = { to: 'a@x.test, b@x.test  c@x.test', smtpHost: ' mailhog ', smtpPort: '1025', tls: 'none', from: ' tp@x.test ', username: '' };
  it('sends what the API requires, typed: recipients as a list, the port as a number', () => {
    expect(emailConfig(base)).toEqual({ to: ['a@x.test', 'b@x.test', 'c@x.test'], smtp_host: 'mailhog', smtp_port: 1025, tls: 'none', from: 'tp@x.test' });
  });
  it('leaves a blank username out and keeps a typed one', () => {
    expect('username' in emailConfig(base)).toBe(false);
    expect(emailConfig({ ...base, username: ' relay ' }).username).toBe('relay');
  });
  it('passes a port that is not a whole number through as typed so the API says why', () => {
    expect(emailConfig({ ...base, smtpPort: '25x' }).smtp_port).toBe('25x');
  });
});

describe('delivery log', () => {
  it('offers a retry only for a dead delivery of a real event, as the API does', () => {
    expect(canRetryDelivery({ status: 'dead', event: 'page.created' })).toBe(true);
    expect(canRetryDelivery({ status: 'dead', event: 'test' })).toBe(false);
    expect(canRetryDelivery({ status: 'dead', event: 'report.ready', test: true })).toBe(false);
    expect(isTestDelivery({ event: 'page.created', test: true })).toBe(true);
    expect(isTestDelivery({ event: 'page.created' })).toBe(false);
    expect(isTestDelivery({ event: 'detection.finding', summary: '[TEST] notification rule x' })).toBe(true);
    for (const status of ['queued', 'retrying', 'delivered', 'failed']) expect(canRetryDelivery({ status, event: 'page.created' })).toBe(false);
  });
  it('colours queued and retrying as waiting, dead as failed', () => {
    expect([deliveryTone('delivered'), deliveryTone('retrying'), deliveryTone('queued'), deliveryTone('dead')]).toEqual(['ok', 'warn', 'warn', 'danger']);
  });
});
