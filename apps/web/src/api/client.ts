import { auth } from '@/lib/auth';
import { API_URL } from '@/lib/env';
import type { Envelope } from './types';

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly requestId?: string;
  readonly details: unknown[];
  constructor(opts: { code: string; message: string; status: number; requestId?: string; details?: unknown[] }) {
    super(opts.message);
    this.name = 'ApiError';
    this.code = opts.code;
    this.status = opts.status;
    this.requestId = opts.requestId;
    this.details = opts.details ?? [];
  }
}

export type Query = Record<string, string | number | boolean | undefined | null>;

interface RequestOpts {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  idempotencyKey?: string;
  reauthToken?: string;
}

/**
 * The contract requires Idempotency-Key on several POSTs and all Phase 1.5 POSTs (optional elsewhere),
 * so we send one on every POST except auth. Callers pass `idempotencyKey` (one per user intent, reused
 * on retries); otherwise a fresh UUID is used per call.
 */
const wantsIdempotency = (method: string, path: string) => method === 'POST' && !path.startsWith('/v1/auth/');

let unauthorizedHandler: (() => void) | null = null;
export const onUnauthorized = (fn: () => void) => {
  unauthorizedHandler = fn;
};

export function buildUrl(path: string, query?: Query): string {
  const url = new URL(API_URL + path, window.location.origin);
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
    }
  }
  return url.toString();
}

export function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const token = auth.getToken();
  return { Accept: 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...extra };
}

export async function toApiError(res: Response): Promise<ApiError> {
  const headerId = res.headers.get('X-Request-ID') ?? undefined;
  try {
    const body = await res.json();
    return new ApiError({
      code: body?.error?.code ?? `HTTP_${res.status}`,
      message: body?.error?.message ?? (res.statusText || 'Request failed'),
      status: res.status,
      requestId: body?.meta?.request_id ?? headerId,
      details: body?.error?.details,
    });
  } catch {
    return new ApiError({
      code: `HTTP_${res.status}`,
      message: res.statusText || 'Request failed',
      status: res.status,
      requestId: headerId,
    });
  }
}

export async function request<T>(method: string, path: string, opts: RequestOpts = {}): Promise<Envelope<T>> {
  const headers = authHeaders(opts.body !== undefined ? { 'Content-Type': 'application/json' } : undefined);
  if (wantsIdempotency(method, path)) headers['Idempotency-Key'] = opts.idempotencyKey ?? crypto.randomUUID();
  if (opts.reauthToken) headers['X-Reauth-Token'] = opts.reauthToken;
  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: opts.signal,
    });
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw e;
    throw new ApiError({
      code: 'NETWORK_ERROR',
      message: 'Could not reach the API. Check that the backend is running.',
      status: 0,
    });
  }
  if (!res.ok) {
    const err = await toApiError(res);
    if (err.status === 401 && path !== '/v1/auth/login') unauthorizedHandler?.();
    throw err;
  }
  return (await res.json()) as Envelope<T>;
}

export const http = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>('GET', path, { query, signal }),
  post: <T>(path: string, body?: unknown, o?: { idempotencyKey?: string; reauthToken?: string }) =>
    request<T>('POST', path, { body: body ?? {}, ...o }),
  patch: <T>(path: string, body: unknown) => request<T>('PATCH', path, { body }),
};
