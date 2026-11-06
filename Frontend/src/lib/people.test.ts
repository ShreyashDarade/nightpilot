import { describe, expect, it } from 'vitest';
import { actorLabel, personLabel } from './people';

describe('personLabel', () => {
  it('shows name and role when the API supplied them', () => {
    expect(personLabel('l2_acme', 'Marcus Webb', 'responder_l2', 'mgr_acme')).toBe('Marcus Webb · L2 Responder');
  });
  it('shows just the name when the role is unknown, and a readable role for unmapped values', () => {
    expect(personLabel('u1', 'Dana', null)).toBe('Dana');
    expect(personLabel('u1', 'Dana', 'billing_admin')).toBe('Dana · billing admin');
  });
  it('falls back to the id label when there is no display name', () => {
    expect(personLabel('usr_l2', null, null)).toBe(actorLabel('usr_l2'));
    expect(personLabel('l2_acme', '  ', 'responder_l2')).toBe('l2_acme');
    expect(personLabel('system', undefined)).toBe('System');
  });
  it('says You for the signed-in user', () => {
    expect(personLabel('me', 'Dana Okafor', 'soc_manager', 'me')).toBe('You');
  });
});
