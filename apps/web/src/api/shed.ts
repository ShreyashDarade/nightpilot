import { ApiError } from './client';

/**
 * Overload shedding. Under load the API answers 503 with `Retry-After: <s>` and `X-Shed: <reason>` (tier-2 routes
 * first; any route when its pool's short wait cap expires). A 429 that carries Retry-After is the same signal.
 * GET queries retry quietly with the previous data still on screen; mutations never auto-retry (they toast).
 */

/** Retries after the first failed attempt (so at most 4 requests per fetch). */
export const SHED_MAX_RETRIES = 3;
/** Never wait longer than this between retries, even if Retry-After says more. */
export const SHED_MAX_DELAY_MS = 60_000;
const BACKOFF_BASE_MS = 1_000;
const BACKOFF_CAP_MS = 8_000;
const JITTER = 0.25;

export const isShed = (e: unknown): e is ApiError => e instanceof ApiError && (e.status === 503 || (e.status === 429 && e.retryAfter !== undefined));

/** Wait before retry number `failureCount + 1`: max(Retry-After, exponential backoff), plus up to 25% jitter (never earlier than asked). */
export function shedDelayMs(failureCount: number, err: unknown, random: () => number = Math.random): number {
  const backoff = Math.min(BACKOFF_BASE_MS * 2 ** Math.max(0, failureCount), BACKOFF_CAP_MS);
  const asked = (isShed(err) ? (err.retryAfter ?? 0) : 0) * 1000;
  const base = Math.max(asked, backoff);
  return Math.min(Math.round(base * (1 + JITTER * random())), Math.max(SHED_MAX_DELAY_MS, asked));
}

/** Query retry predicate: shed responses retry up to SHED_MAX_RETRIES; everything else defers to `base`. */
export function withShedRetry(base: (count: number, err: unknown) => boolean = defaultRetry) {
  return (count: number, err: unknown) => (isShed(err) ? count < SHED_MAX_RETRIES : base(count, err));
}
const defaultRetry = (count: number, err: unknown) => !(err instanceof ApiError && err.status >= 400 && err.status < 500) && count < 2;

/** Query retryDelay: honours Retry-After for shed responses, TanStack's default exponential backoff otherwise. */
export const queryRetryDelay = (failureCount: number, err: unknown) => (isShed(err) ? shedDelayMs(failureCount, err) : Math.min(1000 * 2 ** failureCount, 30_000));

/** "The system is busy. Try again in 7 s." (N from Retry-After). */
export const busyMessage = (retryAfter?: number) => (retryAfter ? `The system is busy. Try again in ${retryAfter} s.` : 'The system is busy. Try again in a moment.');

/** What the page needs to render a "Busy, retrying…" note while showing the last good data. */
export interface BusyQuery {
  isError: boolean;
  error: unknown;
  failureReason?: unknown;
  data?: unknown;
  dataUpdatedAt: number;
}
/** True while a shed response is being retried, or after retries ran out (the poll interval keeps trying). */
export const isBusy = (q: Pick<BusyQuery, 'isError' | 'error' | 'failureReason'>) => isShed(q.failureReason) || (q.isError && isShed(q.error));
