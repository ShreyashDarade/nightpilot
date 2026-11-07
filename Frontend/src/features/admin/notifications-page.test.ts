import { describe, expect, it } from 'vitest';
import { emailConfig } from './notifications-page';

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
