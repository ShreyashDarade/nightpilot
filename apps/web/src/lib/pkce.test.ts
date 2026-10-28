import { describe, expect, it } from 'vitest';
import { buildAuthorizeUrl, challengeS256, isValidVerifier, randomState, randomVerifier, safeReturnTo, savePending, takePending, type PendingLogin } from './pkce';

class MemStore implements Storage {
  private m = new Map<string, string>();
  get length() {
    return this.m.size;
  }
  clear() {
    this.m.clear();
  }
  getItem(k: string) {
    return this.m.get(k) ?? null;
  }
  key(i: number) {
    return [...this.m.keys()][i] ?? null;
  }
  removeItem(k: string) {
    this.m.delete(k);
  }
  setItem(k: string, v: string) {
    this.m.set(k, v);
  }
}

const pending = (state: string, createdAt = Date.now()): PendingLogin => ({ state, verifier: randomVerifier(), redirectUri: 'https://app.test/auth/callback', returnTo: '/cases', mode: 'login', createdAt });

describe('PKCE (RFC 7636, S256)', () => {
  it('verifiers are 43–128 unreserved characters and unique', () => {
    const a = randomVerifier();
    const b = randomVerifier();
    expect(isValidVerifier(a)).toBe(true);
    expect(a).toHaveLength(64);
    expect(a).not.toBe(b);
    expect(isValidVerifier(randomVerifier(32))).toBe(true); // 32 bytes → 43 chars, the minimum
    expect(isValidVerifier('short')).toBe(false);
    expect(isValidVerifier('x'.repeat(129))).toBe(false);
    expect(isValidVerifier(`${'a'.repeat(43)}+`)).toBe(false);
    expect(randomState()).toMatch(/^[A-Za-z0-9_-]{32}$/);
  });

  it('S256 challenge matches the RFC 7636 appendix B test vector', async () => {
    expect(await challengeS256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  it('builds the authorization URL with S256 and openid; reauth forces prompt=login', () => {
    const base = { authorizationEndpoint: 'https://idp.test/authorize', clientId: 'tp-web', redirectUri: 'https://app.test/auth/callback', scopes: ['profile', 'email'], state: 's1', challenge: 'c1' };
    const u = new URL(buildAuthorizeUrl(base));
    expect(u.searchParams.get('response_type')).toBe('code');
    expect(u.searchParams.get('code_challenge_method')).toBe('S256');
    expect(u.searchParams.get('code_challenge')).toBe('c1');
    expect(u.searchParams.get('scope')).toBe('openid profile email');
    expect(u.searchParams.get('prompt')).toBeNull();
    const r = new URL(buildAuthorizeUrl({ ...base, scopes: 'openid email', reauth: true }));
    expect(r.searchParams.get('scope')).toBe('openid email');
    expect(r.searchParams.get('prompt')).toBe('login');
    expect(r.searchParams.get('max_age')).toBe('0');
  });

  it('a pending login is single-use and expires after 10 minutes', () => {
    const store = new MemStore();
    savePending(pending('st-a'), store);
    savePending(pending('st-b'), store);
    expect(takePending('st-a', store)?.returnTo).toBe('/cases');
    expect(takePending('st-a', store)).toBeNull(); // replay refused
    expect(takePending('unknown', store)).toBeNull();
    expect(takePending(null, store)).toBeNull();
    expect(takePending('st-b', store, Date.now() + 11 * 60_000)).toBeNull(); // expired
  });

  it('return_to only allows same-origin relative paths', () => {
    expect(safeReturnTo('/cases/c1')).toBe('/cases/c1');
    expect(safeReturnTo('//evil.test')).toBe('/');
    expect(safeReturnTo('https://evil.test')).toBe('/');
    expect(safeReturnTo('/auth/callback')).toBe('/');
    expect(safeReturnTo(null)).toBe('/');
  });
});
