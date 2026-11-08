import { describe, expect, it } from 'vitest';
import { healthUnreadable } from './system-health';

describe('health that could not be read', () => {
  it('says nothing when the read worked or an earlier answer is still shown', () => {
    expect(healthUnreadable({ isError: false, hasData: true, error: null })).toBeNull();
    expect(healthUnreadable({ isError: true, hasData: true, error: { status: 503 } })).toBeNull();
    expect(healthUnreadable({ isError: false, hasData: false, error: null })).toBeNull(); // still loading
  });
  it('says nothing for a refusal (an account that may not read it): that is not the platform being unwell', () => {
    for (const status of [401, 403, 404, 429]) expect(healthUnreadable({ isError: true, hasData: false, error: { status } })).toBeNull();
  });
  it('says the health is unknown when the platform did not answer or answered with a server error', () => {
    expect(healthUnreadable({ isError: true, hasData: false, error: new TypeError('Failed to fetch') })).toMatch(/did not answer.*nothing is claimed/);
    expect(healthUnreadable({ isError: true, hasData: false, error: { status: 503 } })).toMatch(/answered 503/);
    expect(healthUnreadable({ isError: true, hasData: false, error: { status: 500 } })).toMatch(/answered 500/);
  });
});
