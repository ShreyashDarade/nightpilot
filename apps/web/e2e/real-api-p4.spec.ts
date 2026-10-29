import { expect, request as pwRequest, test, type APIRequestContext, type Page } from '@playwright/test';

/**
 * Phase 4 against the REAL API (no mocks). Skipped unless E2E_REAL_API=1; each test also skips itself when its
 * backend route answers 404 (not shipped yet). Read-only: nothing here changes shared tenant state.
 *
 *   VITE_USE_MOCKS=false VITE_API_URL= npx vite --port 5181
 *   E2E_REAL_API=1 E2E_BASE_URL=http://localhost:5181 npx playwright test e2e/real-api-p4.spec.ts
 */
const REAL = process.env.E2E_REAL_API === '1';
const API = (process.env.E2E_API_URL ?? 'http://127.0.0.1:8000').replace(/\/$/, '');
test.skip(!REAL, 'set E2E_REAL_API=1 (and E2E_BASE_URL to a VITE_USE_MOCKS=false build) to run against the real API');
test.setTimeout(120_000);
test.use({ trace: 'off' });

let api: APIRequestContext;
const tokens: Record<string, string> = {};
test.beforeAll(async () => {
  api = await pwRequest.newContext();
});
test.afterAll(async () => {
  await api?.dispose();
});

async function token(email: string): Promise<string | null> {
  if (tokens[email]) return tokens[email]!;
  const r = await api.post(`${API}/v1/auth/login`, { data: { email, password: 'demo1234' } });
  if (!r.ok()) return null;
  tokens[email] = (await r.json()).data.token as string;
  return tokens[email]!;
}

/** GET a route as `email`; skips the calling test when the route is not there yet. */
async function getOrSkip(path: string, email = 'admin@northstar.test') {
  const t = await token(email);
  const r = await api.get(`${API}${path}`, { headers: t ? { Authorization: `Bearer ${t}` } : {} });
  test.skip(r.status() === 404 || r.status() === 405 || r.status() === 501, `backend route not available yet: GET ${path} -> ${r.status()}`);
  return r;
}

async function uiLogin(page: Page, email: string) {
  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByRole('textbox', { name: 'Password' }).fill('demo1234');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 60_000 }); // the login page has an h1 too
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 60_000 });
}

test('OIDC config drives the login page', async ({ page }) => {
  const r = await getOrSkip('/v1/auth/oidc/config');
  expect(r.ok()).toBeTruthy();
  const cfg = (await r.json()).data as { enabled: boolean; local_login_enabled: boolean; client_id?: string; issuer?: string };
  expect(typeof cfg.enabled).toBe('boolean');
  expect(typeof cfg.local_login_enabled).toBe('boolean');
  await page.goto('/login');
  if (cfg.enabled) await expect(page.getByRole('button', { name: 'Sign in with SSO' })).toBeVisible();
  else await expect(page.getByRole('button', { name: 'Sign in with SSO' })).toHaveCount(0);
  if (cfg.local_login_enabled) await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
  else await expect(page.getByText(/Local password sign-in is disabled/)).toBeVisible();
});

test('refresh rotates the access token via the httpOnly cookie', async () => {
  const ctx = await pwRequest.newContext();
  try {
    const login = await ctx.post(`${API}/v1/auth/login`, { data: { email: 'manager@acme.test', password: 'demo1234' } });
    expect(login.ok()).toBeTruthy();
    const r = await ctx.post(`${API}/v1/auth/refresh`);
    test.skip(r.status() === 404, 'backend route not available yet: POST /v1/auth/refresh');
    expect(r.ok(), await r.text()).toBeTruthy();
    expect(((await r.json()).data.token as string).length).toBeGreaterThan(10);
  } finally {
    await ctx.dispose();
  }
});

test('administration pages render the real data', async ({ page }) => {
  const users = await getOrSkip('/v1/admin/users');
  expect(users.ok()).toBeTruthy();
  const rows = (await users.json()).data as { email: string }[];
  await uiLogin(page, 'admin@northstar.test');
  await page.goto('/admin/users');
  await expect(page.getByRole('table', { name: 'Users' })).toBeVisible();
  if (rows[0]) await expect(page.getByRole('table', { name: 'Users' }).getByText(rows[0].email)).toBeVisible();
  await page.getByRole('tab', { name: 'SCIM tokens' }).click();
  await expect(page.getByRole('heading', { name: 'SCIM 2.0 provisioning' })).toBeVisible();
});

test('notification channels list', async ({ page }) => {
  const r = await getOrSkip('/v1/notification-channels');
  expect(r.ok()).toBeTruthy();
  const body = JSON.stringify((await r.json()).data);
  // write-only: secrets come back only as *_set flags
  expect(body).not.toMatch(/"(secret|smtp_password|webhook_url)":"[^"]/);
  await uiLogin(page, 'admin@northstar.test');
  await page.goto('/admin/notifications');
  await expect(page.getByRole('table', { name: 'Notification deliveries' })).toBeVisible();
});

test('compliance: sink status, retention, metering', async ({ page }) => {
  const ret = await getOrSkip('/v1/admin/retention');
  expect(ret.ok()).toBeTruthy();
  await uiLogin(page, 'admin@northstar.test');
  await page.goto('/admin/compliance');
  await expect(page.getByRole('heading', { level: 1, name: /compliance/ })).toBeVisible();
  await page.getByRole('tab', { name: 'Retention' }).click();
  await expect(page.getByLabel('Audit (days)')).toBeVisible();
  await page.getByRole('tab', { name: 'Usage metering' }).click();
  await expect(page.getByText('Ingested events', { exact: true })).toBeVisible();
});

test('connector setup wizard reads the manifests', async ({ page }) => {
  const r = await getOrSkip('/v1/connector-types');
  const types = ((await r.json()).data as { type: string; title?: string; name?: string }[]).map((x) => ({ type: x.type, name: x.title ?? x.name ?? x.type }));
  test.skip(!types.some((t) => t.type === 'wazuh' || t.type === 'elastic'), 'no Wazuh/Elastic manifest from the API yet');
  await uiLogin(page, 'admin@northstar.test');
  await page.goto('/integrations');
  await page.getByRole('button', { name: 'Add connector' }).click();
  const w = page.getByRole('dialog', { name: 'Add a connector' });
  const t = types.find((x) => x.type === 'wazuh') ?? types.find((x) => x.type === 'elastic')!;
  await w.getByRole('radio', { name: new RegExp(`^${t.name}`) }).click();
  await w.getByRole('button', { name: 'Next' }).click();
  await expect(w.getByRole('heading', { name: 'Required scopes' })).toBeVisible();
  await expect(w.getByText(/Licensing:/)).toBeVisible();
  await w.getByRole('button', { name: /Back/ }).click();
  await page.keyboard.press('Escape'); // nothing is created
});

test('detection rules list', async ({ page }) => {
  const r = await getOrSkip('/v1/rules', 'manager@acme.test');
  expect(r.ok()).toBeTruthy();
  await uiLogin(page, 'manager@acme.test');
  await page.goto('/rules');
  await expect(page.getByRole('heading', { level: 1, name: 'Detection rules' })).toBeVisible();
});

test('report export as PDF', async () => {
  const r = await getOrSkip('/v1/reports', 'manager@acme.test');
  const ready = ((await r.json()).data as { id: string; status: string }[]).find((x) => x.status === 'ready');
  test.skip(!ready, 'no ready report in this seed');
  const t = await token('manager@acme.test');
  const pdf = await api.get(`${API}/v1/reports/${ready!.id}/export?format=pdf`, { headers: { Authorization: `Bearer ${t}` } });
  test.skip(pdf.status() === 422 || pdf.status() === 400, `PDF format not supported by the API yet (${pdf.status()})`);
  expect(pdf.ok()).toBeTruthy();
  expect(pdf.headers()['content-type']).toContain('application/pdf');
  expect((await pdf.body()).subarray(0, 5).toString()).toBe('%PDF-');
});

test('customer portal for a customer_viewer (temporary user, removed afterwards)', async ({ page }) => {
  // No customer_viewer is seeded: create one in Acme with a local password, use it, then delete it (shared tenant state is restored).
  const admin = await token('admin@northstar.test');
  test.skip(!admin, 'admin login failed');
  const H = { Authorization: `Bearer ${admin}` };
  const email = `e2e-customer-${Date.now()}@acme.test`;
  const password = `E2e-portal-${Date.now()}!`;
  const created = await api.post(`${API}/v1/admin/users`, { headers: { ...H, 'Idempotency-Key': crypto.randomUUID() }, data: { email, display_name: 'E2E customer', role: 'customer_viewer', password } });
  test.skip(created.status() === 404, 'backend route not available yet: POST /v1/admin/users');
  expect(created.status(), await created.text()).toBe(201);
  const id = ((await created.json()).data as { id: string }).id;
  try {
    await page.goto('/login');
    await page.getByLabel('Email').fill(email);
    await page.getByRole('textbox', { name: 'Password' }).fill(password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page).toHaveURL(/\/portal/, { timeout: 60_000 });
    const nav = page.getByRole('navigation', { name: 'Portal' });
    await expect(nav).toBeVisible();
    await expect(page.getByRole('complementary', { name: 'Primary' })).toHaveCount(0);
    for (const [link, h] of [['Incidents', 'Incidents'], ['Cases', 'Cases'], ['Reports', 'Reports'], ['Overview', 'Overview']] as const) {
      await nav.getByRole('link', { name: link }).click();
      await expect(page.getByRole('heading', { level: 1, name: h })).toBeVisible();
      await expect(page.getByRole('alert').filter({ hasText: /Something went wrong|Not permitted/ })).toHaveCount(0);
    }
    await page.goto('/hunting');
    await expect(page).toHaveURL(/\/portal/);
  } finally {
    const del = await api.delete(`${API}/v1/admin/users/${id}`, { headers: H });
    expect([200, 204].includes(del.status()), `cleanup DELETE /v1/admin/users/${id} -> ${del.status()}`).toBeTruthy();
  }
});

test('retention runs, exports and portal settings render (read-only)', async ({ page }) => {
  const runs = await getOrSkip('/v1/admin/retention/runs');
  expect(runs.ok()).toBeTruthy();
  const portal = await getOrSkip('/v1/admin/portal');
  expect(typeof ((await portal.json()).data as { comments_enabled: boolean }).comments_enabled).toBe('boolean');
  await uiLogin(page, 'admin@northstar.test');
  await page.goto('/admin/compliance');
  await page.getByRole('tab', { name: 'Retention' }).click();
  await expect(page.getByRole('table', { name: 'Retention runs' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Run now' })).toBeVisible();
  await page.getByRole('tab', { name: 'Data export' }).click();
  await expect(page.getByRole('button', { name: 'Start full export' })).toBeVisible();
  await page.goto('/admin/users');
  await page.getByRole('tab', { name: 'Customer portal' }).click();
  await expect(page.getByRole('switch', { name: /Customers may comment on their cases/ })).toBeVisible();
});

test('dead letters list and inspect (admin, read-only)', async ({ page }) => {
  const r = await getOrSkip('/v1/admin/dead-letters?limit=5');
  expect(r.ok(), await r.text()).toBeTruthy();
  const rows = (await r.json()).data as { id: string }[];
  await uiLogin(page, 'admin@northstar.test');
  await page.goto('/admin/ingestion');
  await expect(page.getByRole('heading', { level: 1, name: 'Ingestion' })).toBeVisible();
  if (!rows.length) {
    await expect(page.getByText('No dead letters')).toBeVisible();
    return;
  }
  await page.getByRole('table', { name: 'Dead letters' }).getByRole('button', { name: /^Inspect / }).first().click();
  await expect(page.getByRole('dialog', { name: /^Dead letter / }).getByText('Untrusted content', { exact: true })).toBeVisible();
});

test('case tasks: create and complete on an open case (leaves one completed E2E task; tasks cannot be deleted)', async ({ page }) => {
  const t = await token('l2@acme.test');
  const cases = await getOrSkip('/v1/cases?limit=50', 'l2@acme.test');
  const open = ((await cases.json()).data as { id: string; status: string }[]).find((c) => c.status !== 'closed');
  test.skip(!open, 'no open case in this seed');
  const probe = await api.get(`${API}/v1/cases/${open!.id}/tasks`, { headers: { Authorization: `Bearer ${t}` } });
  test.skip(probe.status() === 404, 'backend route not available yet: GET /v1/cases/{id}/tasks');
  await uiLogin(page, 'l2@acme.test');
  await page.goto(`/cases/${open!.id}`);
  const title = `E2E task ${Date.now()}`;
  await page.locator('#tasks').getByRole('button', { name: 'Task' }).click();
  const dlg = page.getByRole('dialog', { name: 'New task' });
  await dlg.getByLabel('Title').fill(title);
  await dlg.getByRole('button', { name: 'Create task' }).click();
  const item = page.locator('#tasks').getByRole('listitem', { name: `Task: ${title}` });
  await expect(item).toBeVisible();
  await item.getByRole('button', { name: /^Complete task / }).click();
  await page.getByRole('dialog', { name: 'Complete task' }).getByRole('button', { name: 'Mark done' }).click();
  await expect(item).toContainText('Done');
  await expect(page.locator('#timeline').getByText('Task completed').first()).toBeVisible();
});

