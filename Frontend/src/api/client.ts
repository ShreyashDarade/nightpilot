import { auth } from '@/lib/auth/auth';
import { API_URL } from '@/lib/config/env';
import type { Envelope, Tenant } from './types';

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly requestId?: string;
  readonly details: unknown[];
  /** seconds, from Retry-After on 429 RATE_LIMITED */
  readonly retryAfter?: number;
  /** X-Shed reason when the API shed this request under overload (503) */
  readonly shed?: string;
  constructor(opts: { code: string; message: string; status: number; requestId?: string; details?: unknown[]; retryAfter?: number; shed?: string }) {
    super(opts.message);
    this.name = 'ApiError';
    this.code = opts.code;
    this.status = opts.status;
    this.requestId = opts.requestId;
    this.details = opts.details ?? [];
    this.retryAfter = opts.retryAfter;
    this.shed = opts.shed;
  }
}

export type Query = Record<string, string | number | boolean | undefined | null>;

interface RequestOpts {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  idempotencyKey?: string;
  reauthToken?: string;
  /** Extra headers, e.g. If-Match for optimistic concurrency. */
  headers?: Record<string, string>;
  /** internal: set on the single retry after a token refresh */
  _retried?: boolean;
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
  const ra = Number(res.headers.get('Retry-After'));
  const retryAfter = Number.isFinite(ra) && ra > 0 ? Math.ceil(ra) : undefined;
  const shed = res.headers.get('X-Shed') ?? undefined;
  try {
    const body = await res.json();
    return new ApiError({
      code: body?.error?.code ?? `HTTP_${res.status}`,
      message: body?.error?.message ?? (res.statusText || 'Request failed'),
      status: res.status,
      requestId: body?.meta?.request_id ?? headerId,
      details: body?.error?.details,
      retryAfter,
      shed,
    });
  } catch {
    return new ApiError({
      code: `HTTP_${res.status}`,
      message: res.statusText || 'Request failed',
      status: res.status,
      requestId: headerId,
      retryAfter,
      shed,
    });
  }
}

export async function request<T>(method: string, path: string, opts: RequestOpts = {}): Promise<Envelope<T>> {
  const sentToken = auth.getToken();
  const isForm = typeof FormData !== 'undefined' && opts.body instanceof FormData; // multipart: the browser sets the boundary itself
  const headers = authHeaders(opts.body !== undefined && !isForm ? { 'Content-Type': 'application/json' } : undefined);
  if (wantsIdempotency(method, path)) headers['Idempotency-Key'] = opts.idempotencyKey ?? crypto.randomUUID();
  if (opts.reauthToken) headers['X-Reauth-Token'] = opts.reauthToken;
  if (opts.headers) Object.assign(headers, opts.headers);
  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      // auth routes set/rotate the httpOnly refresh cookie
      credentials: path.startsWith('/v1/auth/') ? 'include' : 'same-origin',
      body: opts.body === undefined ? undefined : isForm ? (opts.body as FormData) : JSON.stringify(opts.body),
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
    if (err.requestId) lastRequestId = err.requestId;
    if (err.status === 401 && !NO_REFRESH.test(path) && !isReauthRequired(err)) {
      // Access tokens are short-lived (15 min): rotate once via the httpOnly refresh cookie, then retry.
      // If another request already rotated the token while this one was in flight, just retry with the new one.
      if (!opts._retried && (auth.getToken() !== sentToken || (await refreshSession()))) return request<T>(method, path, { ...opts, _retried: true });
      unauthorizedHandler?.();
    }
    throw err;
  }
  // 204 No Content (DELETE routes): no body to parse; the data is undefined and the request id comes from the header.
  if (res.status === 204) {
    lastRequestId = res.headers.get('X-Request-ID') ?? lastRequestId;
    return { data: undefined as T, meta: { request_id: lastRequestId ?? '' } };
  }
  const env = (await res.json()) as Envelope<T>;
  lastRequestId = (env as { meta?: { request_id?: string } }).meta?.request_id ?? res.headers.get('X-Request-ID') ?? lastRequestId;
  return env;
}

let lastRequestId: string | undefined;
/** The request id of the most recent API response (for error reports). */
export const getLastRequestId = () => lastRequestId;

/** Auth routes never trigger a refresh (a failing login/refresh/logout must not loop). */
const NO_REFRESH = /^\/v1\/auth\/(login|refresh|logout|oidc\/)/;
let refreshing: Promise<boolean> | null = null;
/**
 * POST /v1/auth/refresh with the httpOnly refresh cookie (the client never sees the refresh token). Single-flight:
 * concurrent 401s share one rotation. Resolves true when a new access token was stored.
 */
export function refreshSession(): Promise<boolean> {
  if (!auth.getToken()) return Promise.resolve(false);
  refreshing ??= (async () => {
    try {
      const r = await fetch(buildUrl('/v1/auth/refresh'), { method: 'POST', credentials: 'include', headers: { Accept: 'application/json' } });
      if (!r.ok) return false;
      const body = (await r.json()) as { data?: { token?: string; tenants?: Tenant[] } };
      if (!body.data?.token) return false;
      if (Array.isArray(body.data.tenants) && body.data.tenants.length) auth.setTenants(body.data.tenants);
      auth.setToken(body.data.token);
      return true;
    } catch {
      return false;
    } finally {
      refreshing = null;
    }
  })();
  return refreshing;
}

/**
 * POST /v1/auth/logout revokes the session (and its refresh cookie); local state is cleared regardless.
 * Resolves the IdP's RP-initiated logout URL when the session came from OIDC (to end the IdP session too).
 */
export async function logoutSession(): Promise<string | null> {
  try {
    const r = await fetch(buildUrl('/v1/auth/logout'), { method: 'POST', credentials: 'include', headers: authHeaders({ 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() }), body: '{}' });
    if (!r.ok) return null;
    const body = (await r.json().catch(() => null)) as { data?: { end_session_url?: string | null } } | null;
    const url = body?.data?.end_session_url;
    return url && /^https?:[/][/]/.test(url) ? url : null;
  } catch {
    return null; // offline: still sign out locally
  }
}

/**
 * Authenticated file fetch for export endpoints (a plain link can't send the Authorization header).
 * Returns the body as a Blob plus the server-suggested filename.
 */
export async function fetchFile(path: string, query?: Query): Promise<{ blob: Blob; filename: string | null; contentType: string; headers: Headers }> {
  let res: Response;
  try {
    res = await fetch(buildUrl(path, query), { headers: authHeaders({ Accept: '*/*' }) });
  } catch {
    throw new ApiError({ code: 'NETWORK_ERROR', message: 'Could not reach the API. Check that the backend is running.', status: 0 });
  }
  if (!res.ok) {
    const err = await toApiError(res);
    if (err.status === 401) unauthorizedHandler?.();
    throw err;
  }
  const cd = res.headers.get('Content-Disposition') ?? '';
  const filename = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd)?.[1] ?? null;
  return { blob: await res.blob(), filename, contentType: res.headers.get('Content-Type') ?? 'application/octet-stream', headers: res.headers };
}

/** Saves a Blob as a file download. */
export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/**
 * Re-authentication needed (X-Reauth-Token missing or expired). The contract form is 403 `REAUTH_REQUIRED`; a 401
 * is a bad session only. Until the backend switches, its old 401 "Re-authentication required…" shape (and the
 * mocks' former 403 + details.rule) are still recognised, so none of them ever signs the user out.
 */
export const isReauthRequired = (e: unknown): boolean =>
  e instanceof ApiError &&
  (e.code === 'REAUTH_REQUIRED' ||
    (e.status === 401 && /re-?authenticat/i.test(e.message)) ||
    (e.status === 403 && JSON.stringify(e.details).includes('reauth_required')));

/** Route not deployed on this backend yet (vs. a missing record). Pages show "not available yet", never a crash. */
export const isUnavailable = (e: unknown): boolean =>
  e instanceof ApiError && (e.status === 405 || e.status === 501 || (e.status === 404 && (e.code === 'HTTP_404' || /route not found/i.test(e.message))));

export const http = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>('GET', path, { query, signal }),
  post: <T>(path: string, body?: unknown, o?: { idempotencyKey?: string; reauthToken?: string }) =>
    request<T>('POST', path, { body: body ?? {}, ...o }),
  patch: <T>(path: string, body: unknown, o?: { reauthToken?: string; headers?: Record<string, string> }) => request<T>('PATCH', path, { body, ...o }),
  put: <T>(path: string, body: unknown, o?: { reauthToken?: string; headers?: Record<string, string> }) => request<T>('PUT', path, { body, ...o }),
  /** multipart upload (an archive): the form is sent as is, with an Idempotency-Key like any POST */
  postForm: <T>(path: string, form: FormData, o?: { idempotencyKey?: string }) => request<T>('POST', path, { body: form, ...o }),
  /** DELETE routes answer 204 with an empty body; the resolved data is undefined. */
  delete: (path: string) => request<undefined>('DELETE', path),
};
