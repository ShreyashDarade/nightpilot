/**
 * Shared helpers for the console's end-to-end suite. Every spec runs against a LIVE stack: a real API and database, real
 * sign-in, real data. There is no mock layer in the console any more and none may be added here.
 *
 * Environment
 *   E2E_BASE_URL           required. The origin that serves the console and proxies /v1 (the Caddy edge, e.g.
 *                          https://triagepilot.localhost:8443), or a `vite` dev server started with the same-origin /v1 proxy.
 *   E2E_PASSWORD           the password of the scan accounts; or
 *   E2E_PASSWORD_FILE      a file holding it (default: deploy/prod/out/security/.scan-password at the repository root).
 *                          The value is read into memory only: it is never printed, logged or put in a trace name.
 *   E2E_TENANT             a | b | c (default a): accounts are <role>@<tenant>.scan.example (the tutorial recorder sets it per tutorial, see e2e/tutorials/needs.ts)
 *
 * Accounts (deploy/scan/scan_seed.py): viewer = customer_viewer, analyst = analyst_l1, responder = responder_l2,
 * manager = soc_manager, admin, auditor.
 *
 * API calls are made from inside the page (fetch in the browser), not from Node: the browser resolves *.localhost names and
 * Node does not, and it is the same origin the console itself uses.
 */
import { expect, test, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type RoleKey = 'viewer' | 'analyst' | 'responder' | 'manager' | 'admin' | 'auditor';
export const BACKEND_ROLE: Record<RoleKey, string> = {
  viewer: 'customer_viewer',
  analyst: 'analyst_l1',
  responder: 'responder_l2',
  manager: 'soc_manager',
  admin: 'admin',
  auditor: 'auditor',
};
export const ROLES = Object.keys(BACKEND_ROLE) as RoleKey[];

export const BASE_URL = process.env.E2E_BASE_URL;
// The package is an ES module: no __dirname. This file is Frontend/e2e/support/live.ts, so the repository root is three levels up.
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

/** Skips the whole file with a clear reason when the suite is pointed at nothing. Call at the top of every spec. */
export function requireLiveStack() {
  test.skip(!BASE_URL, 'set E2E_BASE_URL to the live stack (see e2e/support/live.ts)');
}

let cachedPassword: string | undefined;
function password(): string {
  if (cachedPassword) return cachedPassword;
  const fromEnv = process.env.E2E_PASSWORD;
  if (fromEnv) return (cachedPassword = fromEnv);
  const file = process.env.E2E_PASSWORD_FILE ?? path.join(REPO_ROOT, 'deploy/prod/out/security/.scan-password');
  return (cachedPassword = readFileSync(file, 'utf8').trim());
}

export const accountEmail = (role: RoleKey, tenant = process.env.E2E_TENANT ?? 'a') => `${role}@${tenant}.scan.example`;

/** Signs in through the real login form and waits for the console to leave /login. Returns the signed-in role's email. */
export async function signIn(page: Page, role: RoleKey, tenant?: string): Promise<string> {
  const email = accountEmail(role, tenant);
  await page.goto('/login');
  await page.getByLabel('Email').fill(email, { timeout: 60_000 });
  await page.getByLabel('Password').fill(password());
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 60_000 });
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 60_000 });
  return email;
}

/** Client-side navigation (no reload), the way a signed-in user moves around; safe on any origin the API's CSRF guard allows. */
export async function goTo(page: Page, to: string, heading?: RegExp) {
  await page.evaluate((p) => {
    history.pushState(null, '', p);
    dispatchEvent(new PopStateEvent('popstate'));
  }, to);
  await expect(heading ? page.getByRole('heading', { level: 1, name: heading }).first() : page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 60_000 });
  await page.waitForLoadState('networkidle', { timeout: 45_000 }).catch(() => undefined);
}

export interface ApiResult<T = unknown> {
  status: number;
  data: T | null;
  error: { code?: string; message?: string } | null;
}

/** A call to the real API as the user who is signed in on `page` (the bearer token comes from the console's own storage). */
export async function api<T = unknown>(
  page: Page,
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  url: string,
  body?: unknown,
  extraHeaders: Record<string, string> = {},
): Promise<ApiResult<T>> {
  return page.evaluate(
    async ({ method, url, body, extraHeaders }) => {
      const token = localStorage.getItem('tp_token');
      const headers: Record<string, string> = { Accept: 'application/json', ...extraHeaders };
      if (token && !headers.Authorization) headers.Authorization = `Bearer ${token}`;
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      if (method !== 'GET' && !headers['Idempotency-Key']) headers['Idempotency-Key'] = crypto.randomUUID();
      const r = await fetch(url, { method, headers, credentials: 'include', body: body === undefined ? undefined : JSON.stringify(body) });
      const j = (await r.json().catch(() => ({}))) as { data?: unknown; error?: { code?: string; message?: string } };
      return { status: r.status, data: (j.data ?? null) as never, error: j.error ?? null };
    },
    { method, url, body, extraHeaders },
  );
}

/**
 * Logs in to the real API from inside `page` (which must already be on the stack's origin) and returns a bearer token, for
 * specs that act as a second user without touching the console's own session. Pass it as `{ Authorization: bearer(token) }`
 * in api()'s headers. The token is kept in memory only.
 */
export async function apiLogin(page: Page, role: RoleKey, tenant?: string): Promise<string> {
  const email = accountEmail(role, tenant);
  const pw = password();
  const r = await page.evaluate(
    async ({ email, pw }) => {
      const res = await fetch('/v1/auth/login', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ email, password: pw }) });
      const j = (await res.json().catch(() => ({}))) as { data?: { token?: string }; error?: { code?: string } };
      return { status: res.status, token: j.data?.token ?? null, code: j.error?.code ?? null };
    },
    { email, pw },
  );
  expect(r.status, `API login for ${email}: ${r.code ?? ''}`).toBe(200);
  return r.token!;
}
export const bearer = (token: string) => `Bearer ${token}`;

/**
 * DELETE a resource that policy protects with re-authentication (notification channels, ...): re-authenticates the signed-in user with the scan password, then deletes with the
 * X-Reauth-Token. Returns the DELETE's result so a cleanup can say loudly when a fixture could not be removed (a silent 403 is how fixtures used to be left behind).
 */
export async function apiDeleteReauth(page: Page, url: string, headers: Record<string, string> = {}): Promise<ApiResult> {
  const r = await api<{ reauth_token: string }>(page, 'POST', '/v1/auth/reauth', { password: password() }, headers);
  if (r.status !== 200 || !r.data) return { status: r.status, data: null, error: r.error };
  return api(page, 'DELETE', url, undefined, { ...headers, 'X-Reauth-Token': r.data.reauth_token });
}

/** The scan password, for re-authentication dialogs ("Confirm your password"). Never log it. */
export const reauthPassword = password;

/** The signed-in user's effective permissions, exactly as the API reports them. */
export async function myPermissions(page: Page): Promise<{ role: string; permissions: string[] }> {
  const r = await api<{ user: { role: string }; permissions: string[] }>(page, 'GET', '/v1/me');
  expect(r.status, JSON.stringify(r.error)).toBe(200);
  return { role: r.data!.user.role, permissions: r.data!.permissions };
}

/**
 * Hold a HoldButton until the expected state appears, then release. HoldButton confirms on the first animation frame after a
 * wall-clock hold; under load frames are delayed, so a fixed-length hold can release too early.
 */
export async function holdUntil(page: Page, name: RegExp, done: ReturnType<Page['getByText']>, maxMs = 20_000) {
  const btn = page.getByRole('button', { name }).first();
  await expect(btn).toBeEnabled();
  await btn.scrollIntoViewIfNeeded();
  const box = await btn.boundingBox();
  if (!box) throw new Error('hold button not visible');
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  try {
    await expect(done).toBeVisible({ timeout: maxMs });
  } finally {
    await page.mouse.up();
  }
}

/** A GET for a non-JSON body (JSONL / CSV / PDF exports). Returns the status, content type, the first bytes as text, and the full text. */
export async function apiRaw(page: Page, url: string, headers: Record<string, string> = {}): Promise<{ status: number; contentType: string; head: string; text: string }> {
  return page.evaluate(
    async ({ url, headers }) => {
      const token = localStorage.getItem('tp_token');
      const h: Record<string, string> = { ...headers };
      if (token && !h.Authorization) h.Authorization = `Bearer ${token}`;
      const r = await fetch(url, { headers: h, credentials: 'include' });
      const buf = new Uint8Array(await r.arrayBuffer());
      const head = Array.from(buf.slice(0, 8)).map((b) => String.fromCharCode(b)).join('');
      const text = r.headers.get('content-type')?.includes('pdf') ? '' : new TextDecoder().decode(buf);
      return { status: r.status, contentType: r.headers.get('content-type') ?? '', head, text };
    },
    { url, headers },
  );
}

const tokenCache = new Map<string, string>();
/** API calls as `role` without touching the console's own session (the token is cached per worker and per tenant, kept in memory only). */
export async function as(page: Page, role: RoleKey) {
  if (page.url() === 'about:blank') await page.goto('/login');
  const key = `${process.env.E2E_TENANT ?? 'a'}:${role}`;
  let t = tokenCache.get(key);
  if (!t) {
    t = await apiLogin(page, role);
    tokenCache.set(key, t);
  }
  const h = { Authorization: bearer(t) };
  return {
    get: <T = unknown>(u: string) => api<T>(page, 'GET', u, undefined, h),
    post: <T = unknown>(u: string, b?: unknown) => api<T>(page, 'POST', u, b ?? {}, h),
    patch: <T = unknown>(u: string, b?: unknown) => api<T>(page, 'PATCH', u, b ?? {}, h),
    put: <T = unknown>(u: string, b?: unknown, hh: Record<string, string> = {}) => api<T>(page, 'PUT', u, b ?? {}, { ...h, ...hh }),
    raw: (u: string) => apiRaw(page, u, h),
  };
}

/** Skips the calling test when the backend route is not there (404/405/501), like a route that has not shipped. */
export function skipIfMissing(r: { status: number }, what: string) {
  test.skip([404, 405, 501].includes(r.status), `backend route not available: ${what} -> ${r.status}`);
}

/** Signs out through the account menu (client-side), as a user would, and waits for the login form. */
export async function signOut(page: Page) {
  await page.getByRole('button', { name: /^Account menu for/ }).click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible({ timeout: 30_000 });
}

/** Fills the "Confirm your password" re-authentication dialog when policy asks for it (it may or may not). */
export async function confirmReauthIfAsked(page: Page, waitMs = 4_000) {
  const dlg = page.getByRole('dialog', { name: 'Confirm your password' });
  if (await dlg.waitFor({ state: 'visible', timeout: waitMs }).then(() => true, () => false)) {
    await dlg.getByRole('textbox', { name: 'Password' }).fill(password());
    await dlg.getByRole('button', { name: 'Confirm' }).click();
  }
}
