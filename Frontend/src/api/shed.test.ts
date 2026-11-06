import { describe, expect, it } from 'vitest';
import { ApiError, toApiError } from './client';
import { SHED_MAX_DELAY_MS, SHED_MAX_RETRIES, busyMessage, isBusy, isShed, queryRetryDelay, shedDelayMs, withShedRetry } from './shed';

const err = (status: number, retryAfter?: number) => new ApiError({ code: `HTTP_${status}`, message: 'x', status, retryAfter });
const res = (status: number, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify({ error: { code: 'OVERLOADED', message: 'busy', details: [] }, meta: { request_id: 'r' } }), { status, headers: { 'Content-Type': 'application/json', ...headers } });

describe('overload shedding helpers', () => {
  it('reads Retry-After and X-Shed from a 503', async () => {
    const e = await toApiError(res(503, { 'Retry-After': '7', 'X-Shed': 'tier2' }));
    expect(e.status).toBe(503);
    expect(e.retryAfter).toBe(7);
    expect(e.shed).toBe('tier2');
    expect(isShed(e)).toBe(true);
  });

  it('treats 503 and 429+Retry-After as shed, nothing else', () => {
    expect(isShed(err(503))).toBe(true);
    expect(isShed(err(503, 3))).toBe(true);
    expect(isShed(err(429, 5))).toBe(true);
    expect(isShed(err(429))).toBe(false);
    expect(isShed(err(500))).toBe(false);
    expect(isShed(err(404))).toBe(false);
    expect(isShed(new Error('x'))).toBe(false);
  });

  it('waits at least Retry-After (jitter only adds), and at least the backoff', () => {
    for (const r of [0, 0.5, 0.999]) {
      expect(shedDelayMs(0, err(503, 5), () => r)).toBeGreaterThanOrEqual(5_000);
      expect(shedDelayMs(0, err(503, 5), () => r)).toBeLessThanOrEqual(5_000 * 1.25);
    }
    // Retry-After shorter than the backoff: the backoff wins (1s, 2s, 4s, capped at 8s)
    expect(shedDelayMs(0, err(503, 1), () => 0)).toBe(1_000);
    expect(shedDelayMs(1, err(503, 1), () => 0)).toBe(2_000);
    expect(shedDelayMs(2, err(503), () => 0)).toBe(4_000);
    expect(shedDelayMs(9, err(503), () => 0)).toBe(8_000);
    // jitter spreads the herd
    expect(shedDelayMs(0, err(503), () => 0)).toBeLessThan(shedDelayMs(0, err(503), () => 0.99));
  });

  it('caps the wait, but never goes below what the server asked for', () => {
    expect(shedDelayMs(0, err(503, 45), () => 1)).toBeLessThanOrEqual(SHED_MAX_DELAY_MS);
    expect(shedDelayMs(0, err(503, 3600), () => 0.9)).toBe(3_600_000);
  });

  it('retries a shed response up to the cap, then gives up', () => {
    const retry = withShedRetry();
    const results = Array.from({ length: SHED_MAX_RETRIES + 2 }, (_, n) => retry(n, err(503, 2)));
    expect(results).toEqual([true, true, true, false, false]);
    expect(retry(0, err(429, 2))).toBe(true);
  });

  it('keeps the existing rules for everything else', () => {
    const retry = withShedRetry();
    expect(retry(0, err(404))).toBe(false);
    expect(retry(0, err(429))).toBe(false);
    expect(retry(0, err(500))).toBe(true);
    expect(retry(2, err(500))).toBe(false);
    const custom = withShedRetry((n, e) => (e as ApiError).status !== 403 && n < 1);
    expect(custom(0, err(403))).toBe(false);
    expect(custom(0, err(503))).toBe(true);
    expect(custom(2, err(503))).toBe(true);
    expect(custom(3, err(503))).toBe(false);
  });

  it('queryRetryDelay honours Retry-After for shed and falls back to the usual backoff', () => {
    expect(queryRetryDelay(0, err(503, 9))).toBeGreaterThanOrEqual(9_000);
    expect(queryRetryDelay(1, err(500))).toBe(2_000);
  });

  it('busy message names the wait', () => {
    expect(busyMessage(7)).toBe('The system is busy. Try again in 7 s.');
    expect(busyMessage()).toBe('The system is busy. Try again in a moment.');
  });

  it('isBusy: while retrying a shed, or after retries ran out; not for other errors', () => {
    expect(isBusy({ isError: false, error: null, failureReason: err(503, 1) })).toBe(true);
    expect(isBusy({ isError: true, error: err(503), failureReason: err(503) })).toBe(true);
    expect(isBusy({ isError: true, error: err(500), failureReason: err(500) })).toBe(false);
    expect(isBusy({ isError: false, error: null, failureReason: null })).toBe(false);
  });
});
