import { describe, expect, it } from 'vitest';
import { errorInfo } from '@/components/ui/feedback';
import { toApiError } from './client';

const res = (status: number, body: unknown, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });

describe('Phase 4 error codes', () => {
  it('429 RATE_LIMITED reads Retry-After and says when to retry', async () => {
    const e = await toApiError(res(429, { error: { code: 'RATE_LIMITED', message: 'Too many search requests; try again in 59 seconds', details: [] }, meta: { request_id: 'req_rl' } }, { 'Retry-After': '59' }));
    expect(e.retryAfter).toBe(59);
    const i = errorInfo(e);
    expect(i.title).toBe('Too many attempts');
    expect(i.message).toBe('Too many attempts, retry in 59s.');
    expect(i.requestId).toBe('req_rl');
  });

  it('429 without Retry-After still gives a usable message', async () => {
    const e = await toApiError(res(429, { error: { code: 'RATE_LIMITED', message: 'x', details: [] }, meta: {} }));
    expect(e.retryAfter).toBeUndefined();
    expect(errorInfo(e).message).toBe('Too many attempts, retry in a moment.');
  });

  it('413 explains the upload is too large', async () => {
    const e = await toApiError(res(413, { error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body too large', details: [] }, meta: { request_id: 'r' } }));
    expect(errorInfo(e).title).toBe('Too large');
    expect(errorInfo(e).message).toMatch(/larger than the server accepts/);
  });

  it('403 LOCAL_LOGIN_DISABLED keeps its code for the login page', async () => {
    const e = await toApiError(res(403, { error: { code: 'LOCAL_LOGIN_DISABLED', message: 'Password login is disabled; sign in through your identity provider', details: [] }, meta: {} }));
    expect(e.code).toBe('LOCAL_LOGIN_DISABLED');
    expect(errorInfo(e).forbidden).toBe(true);
  });
});
