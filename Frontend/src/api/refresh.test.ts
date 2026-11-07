import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { auth } from '@/lib/auth/auth';
import { http, onUnauthorized } from './client';

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const unauth = () => json(401, { error: { code: 'AUTHENTICATION_REQUIRED', message: 'expired', details: [] }, meta: { request_id: 'req_1' } });
const bearer = (init?: RequestInit) => (init?.headers as Record<string, string> | undefined)?.Authorization;

describe('access-token refresh', () => {
  const onLost = vi.fn();
  beforeEach(() => {
    auth.setToken('old');
    onUnauthorized(onLost);
    onLost.mockReset();
  });
  afterEach(() => vi.unstubAllGlobals());

  it('on 401 rotates once via POST /v1/auth/refresh (cookie, credentials include) and retries with the new token', async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.includes('/v1/auth/refresh')) return json(200, { data: { token: 'new' }, meta: { request_id: 'r' } });
      return bearer(init) === 'Bearer new' ? json(200, { data: { ok: 1 }, meta: { request_id: 'r2' } }) : unauth();
    }));
    const r = await http.get<{ ok: number }>('/v1/cases');
    expect(r.data.ok).toBe(1);
    const refresh = calls.filter((c) => c.url.includes('/v1/auth/refresh'));
    expect(refresh).toHaveLength(1);
    expect(refresh[0]!.init?.credentials).toBe('include');
    expect(refresh[0]!.init?.method).toBe('POST');
    expect(auth.getToken()).toBe('new');
    expect(onLost).not.toHaveBeenCalled();
  });

  it('concurrent 401s share one refresh', async () => {
    let refreshes = 0;
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      if (url.includes('/v1/auth/refresh')) {
        refreshes++;
        return json(200, { data: { token: 'new2' }, meta: {} });
      }
      return bearer(init) === 'Bearer new2' ? json(200, { data: 1, meta: {} }) : unauth();
    }));
    await Promise.all([http.get('/v1/a'), http.get('/v1/b'), http.get('/v1/c')]);
    expect(refreshes).toBe(1);
  });

  it('when the refresh fails the session ends (no retry loop)', async () => {
    const f = vi.fn(async (_url: string) => unauth());
    vi.stubGlobal('fetch', f);
    await expect(http.get('/v1/cases')).rejects.toMatchObject({ status: 401 });
    expect(f.mock.calls.filter(([u]) => String(u).includes('/v1/auth/refresh'))).toHaveLength(1);
    expect(f.mock.calls.filter(([u]) => String(u).includes('/v1/cases'))).toHaveLength(1);
    expect(onLost).toHaveBeenCalledTimes(1);
  });

  it('auth routes never trigger a refresh', async () => {
    const f = vi.fn(async () => unauth());
    vi.stubGlobal('fetch', f);
    await expect(http.post('/v1/auth/login', { email: 'x', password: 'y' })).rejects.toMatchObject({ status: 401 });
    expect(f).toHaveBeenCalledTimes(1);
  });
});
