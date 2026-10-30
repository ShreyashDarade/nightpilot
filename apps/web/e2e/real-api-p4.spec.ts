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

test('dead letters stay admin only, reads included (API role gate)', async () => {
  await getOrSkip('/v1/admin/dead-letters?limit=1'); // skips when the route is not shipped
  for (const email of ['manager@acme.test', 'l2@acme.test']) {
    const t = await token(email);
    const r = await api.get(`${API}/v1/admin/dead-letters?limit=1`, { headers: { Authorization: `Bearer ${t}` } });
    expect(r.status(), email).toBe(403);
  }
});

/** First case in `status` (one of the open states) for `email`, or null. */
async function caseIn(email: string, statuses: string[]) {
  const t = await token(email);
  const r = await api.get(`${API}/v1/cases?limit=50`, { headers: { Authorization: `Bearer ${t}` } });
  return ((await r.json()).data as { id: string; status: string; severity: string }[]).find((c) => statuses.includes(c.status)) ?? null;
}

test('case lifecycle: severity needs a reason (422 without), change and revert with reasons, owner assign and unassign', async ({ page }) => {
  const c = await caseIn('l2@acme.test', ['open', 'in_progress']);
  test.skip(!c, 'no open case in this seed');
  const t = await token('l2@acme.test');
  const next = c!.severity === 'low' ? 'medium' : 'low';
  const bad = await api.patch(`${API}/v1/cases/${c!.id}`, { headers: { Authorization: `Bearer ${t}` }, data: { severity: next } });
  test.skip(bad.status() === 404, 'backend route not available yet: PATCH /v1/cases/{id}');
  expect(bad.status(), 'a severity change without a reason is refused').toBe(422);

  await uiLogin(page, 'l2@acme.test');
  await page.goto(`/cases/${c!.id}`);
  const changeSeverity = async (to: string, reason: string) => {
    await page.getByRole('button', { name: 'Change severity' }).click();
    const dlg = page.getByRole('dialog', { name: 'Change severity' });
    await dlg.getByLabel('Severity').selectOption(to);
    await expect(dlg.getByRole('button', { name: 'Change severity' })).toBeDisabled(); // reason still empty
    await expect(dlg.getByTestId('sla-preview')).toBeVisible();
    await dlg.getByLabel('Reason').fill(reason);
    await dlg.getByRole('button', { name: 'Change severity' }).click();
    await expect(dlg).toBeHidden();
  };
  await changeSeverity(next, 'E2E: severity change with a reason');
  await expect(page.locator('#timeline').getByText('Severity changed').first()).toBeVisible();
  await expect(page.locator('#timeline').getByText('E2E: severity change with a reason').first()).toBeVisible();
  await changeSeverity(c!.severity, 'E2E: restoring the original severity'); // leaves two timeline events; severity is back

  // owner picker: unassign, assign to myself, then restore the original owner
  const setOwner = async (value: string, toast: RegExp) => {
    await page.getByRole('button', { name: 'Change owner' }).click();
    const o = page.getByRole('dialog', { name: 'Change owner' });
    await o.getByLabel('Owner').selectOption(value);
    await o.getByRole('button', { name: 'Save owner' }).click();
    await expect(page.getByText(toast).first()).toBeVisible();
  };
  await page.getByRole('button', { name: 'Change owner' }).click();
  const original = await page.getByRole('dialog', { name: 'Change owner' }).getByLabel('Owner').inputValue();
  await page.getByRole('dialog', { name: 'Change owner' }).getByRole('button', { name: 'Cancel' }).click();
  const other = original === 'usr_l2_acme' ? '' : 'usr_l2_acme';
  await setOwner(other, other ? /Owner set to/ : /Owner removed/);
  await expect(page.locator('#timeline').getByText('Owner changed').first()).toBeVisible();
  await setOwner(original, original ? /Owner set to/ : /Owner removed/);
});

test('case close and reopen both require a reason (API), reopen restarts the SLA', async () => {
  const c = await caseIn('l2@acme.test', ['in_progress', 'open']);
  test.skip(!c, 'no open case in this seed');
  const h = { Authorization: `Bearer ${await token('l2@acme.test')}` };
  const noReason = await api.patch(`${API}/v1/cases/${c!.id}`, { headers: h, data: { status: 'closed' } });
  test.skip(noReason.status() === 404, 'backend route not available yet: PATCH /v1/cases/{id}');
  expect([409, 422], 'close without a reason is refused (the state machine answers 409, the reason check 422)').toContain(noReason.status());
  const closed = await api.patch(`${API}/v1/cases/${c!.id}`, { headers: h, data: { status: 'closed', closure_reason: 'E2E close', reason: 'E2E close' } });
  expect(closed.ok(), await closed.text()).toBeTruthy();
  const noWhy = await api.patch(`${API}/v1/cases/${c!.id}`, { headers: h, data: { status: 'in_progress' } });
  expect(noWhy.status(), 'reopen without a reason is refused').toBe(422);
  const reopened = await api.patch(`${API}/v1/cases/${c!.id}`, { headers: h, data: { status: 'in_progress', reason: 'E2E reopen' } });
  expect(reopened.ok(), await reopened.text()).toBeTruthy();
  const body = (await reopened.json()).data as { status: string; sla_due_at: string; timeline: { event_type: string }[] };
  expect(body.status).toBe('in_progress');
  expect(+new Date(body.sla_due_at)).toBeGreaterThan(Date.now());
  expect(body.timeline.some((e) => e.event_type === 'reopened')).toBe(true);
});

test('close and reopen from the UI with reasons and the open-task warning', async ({ page }) => {
  const c = await caseIn('l2@acme.test', ['in_progress', 'open']);
  test.skip(!c, 'no open case in this seed');
  const probe = await api.get(`${API}/v1/cases/${c!.id}/tasks`, { headers: { Authorization: `Bearer ${await token('l2@acme.test')}` } });
  test.skip(probe.status() === 404, 'backend route not available yet: GET /v1/cases/{id}/tasks');
  await uiLogin(page, 'l2@acme.test');
  await page.goto(`/cases/${c!.id}`);
  await page.locator('#tasks').getByRole('button', { name: 'Task' }).click();
  const title = `E2E open task ${Date.now()}`;
  const nt = page.getByRole('dialog', { name: 'New task' });
  await nt.getByLabel('Title').fill(title);
  await nt.getByRole('button', { name: 'Create task' }).click();
  const item = page.locator('#tasks').getByRole('listitem', { name: `Task: ${title}` });
  await expect(item).toBeVisible();
  await page.getByRole('button', { name: 'Update status' }).click();
  const dlg = page.getByRole('dialog', { name: 'Update case status' });
  await dlg.getByLabel('Status').selectOption('closed');
  await expect(dlg.getByRole('alert')).toContainText(/open task/);
  await expect(dlg.getByRole('button', { name: 'Save' })).toBeDisabled();
  await dlg.getByLabel(/Closure reason/).fill('E2E: closing with an open task');
  await dlg.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText(/Note: closed with \d+ open task/)).toBeVisible();
  await page.getByRole('button', { name: /Reopen/ }).click();
  const re = page.getByRole('dialog', { name: 'Reopen or close the case' });
  await re.getByLabel('Why reopen?').fill('E2E: reopening');
  await re.getByRole('button', { name: 'Save' }).click();
  await expect(page.locator('#timeline').getByText('Case reopened').first()).toBeVisible();
  await item.getByRole('button', { name: /^Cancel task / }).click(); // leave no open task behind
  await expect(item).toContainText('Cancelled');
});

test('audit export: JSONL carries the _chain line; a filtered export says it is a subset; analysts are refused', async ({ page }) => {
  const mgr = { Authorization: `Bearer ${await token('manager@acme.test')}` };
  const probe = await api.get(`${API}/v1/audit-events/export?format=jsonl&limit=5`, { headers: mgr });
  test.skip(probe.status() === 404, 'backend route not available yet: GET /v1/audit-events/export');
  expect(probe.ok(), await probe.text()).toBeTruthy();
  const lines = (await probe.text()).trim().split('\n');
  expect(JSON.parse(lines.at(-1)!)._chain).toMatchObject({ count: 5, event_hashes_valid: true, complete_chain: false });
  const denied = await api.get(`${API}/v1/audit-events/export?format=csv`, { headers: { Authorization: `Bearer ${await token('l2@acme.test')}` } });
  expect(denied.status()).toBe(403);

  await uiLogin(page, 'manager@acme.test');
  await page.goto('/admin/audit');
  const dl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export JSONL' }).click();
  expect((await dl).suggestedFilename()).toMatch(/\.jsonl$/);
  const panel = page.getByTestId('export-verification');
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('Event hashes recompute: Yes');
  await page.getByLabel('Actor').fill('usr_l2_acme');
  const dl2 = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export CSV' }).click();
  expect((await dl2).suggestedFilename()).toMatch(/\.csv$/);
  await expect(panel).toContainText(/Filtered subset/);
  await expect(panel).toContainText('Complete chain: No');
});

test('alert risk score can be reproduced (read-only)', async ({ page }) => {
  const t = await token('l2@acme.test');
  const alerts = await api.get(`${API}/v1/alerts?limit=1`, { headers: { Authorization: `Bearer ${t}` } });
  const id = ((await alerts.json()).data as { id: string }[])[0]?.id;
  test.skip(!id, 'no alerts in this seed');
  const r = await api.get(`${API}/v1/alerts/${id}/score/reproduce`, { headers: { Authorization: `Bearer ${t}` } });
  test.skip(r.status() === 404, 'backend route not available yet: GET /v1/alerts/{id}/score/reproduce');
  expect(r.ok(), await r.text()).toBeTruthy();
  await uiLogin(page, 'l2@acme.test');
  await page.goto(`/alerts/${id}`);
  await page.getByRole('button', { name: 'Reproduce score' }).click();
  await expect(page.getByText(/Reproduced: the same score under |Differs in \d+ fields?|no longer available/)).toBeVisible();
});


/* ------------------------------------------------------------------ role-permission update (auditor, customer_viewer, rules) */
/** Creates a temporary Acme user with `role`, runs `fn(email, password, bearer)`, then deletes it (shared tenant state is restored). */
async function withTempUser(role: string, fn: (email: string, password: string, bearer: string) => Promise<void>) {
  const admin = await token('admin@northstar.test');
  test.skip(!admin, 'admin login failed');
  const H = { Authorization: `Bearer ${admin}` };
  const email = `e2e-${role}-${Date.now()}@acme.test`;
  const password = `E2e-${role}-${Date.now()}!`;
  const created = await api.post(`${API}/v1/admin/users`, { headers: { ...H, 'Idempotency-Key': crypto.randomUUID() }, data: { email, display_name: `E2E ${role}`, role, password } });
  test.skip(created.status() === 404, 'backend route not available yet: POST /v1/admin/users');
  expect(created.status(), await created.text()).toBe(201);
  const id = ((await created.json()).data as { id: string }).id;
  try {
    const login = await api.post(`${API}/v1/auth/login`, { data: { email, password } });
    expect(login.ok(), await login.text()).toBeTruthy();
    await fn(email, password, (await login.json()).data.token as string);
  } finally {
    const del = await api.delete(`${API}/v1/admin/users/${id}`, { headers: H });
    expect([200, 204].includes(del.status()), `cleanup DELETE /v1/admin/users/${id} -> ${del.status()}`).toBeTruthy();
  }
}
async function uiLoginPassword(page: Page, email: string, password: string) {
  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.getByRole('textbox', { name: 'Password' }).fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 60_000 });
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 60_000 });
}

test('auditor: admin settings are visible read-only; exports, SCIM, dead letters and raw evidence stay hidden', async ({ page }) => {
  await withTempUser('auditor', async (email, password, bearer) => {
    const H = { Authorization: `Bearer ${bearer}` };
    for (const p of ['/v1/admin/audit-sink', '/v1/admin/retention', '/v1/admin/retention/runs', '/v1/admin/portal', '/v1/admin/scoring', '/v1/usage/metering']) {
      expect((await api.get(`${API}${p}`, { headers: H })).status(), `auditor GET ${p}`).toBe(200);
    }
    for (const p of ['/v1/admin/exports', '/v1/admin/scim/tokens', '/v1/admin/dead-letters', '/v1/admin/users']) {
      expect((await api.get(`${API}${p}`, { headers: H })).status(), `auditor GET ${p}`).toBe(403);
    }
    await uiLoginPassword(page, email, password);
    const nav = page.getByRole('complementary', { name: 'Primary' });
    await expect(nav.getByRole('link', { name: 'Administration · Compliance' })).toBeVisible();
    await expect(nav.getByRole('link', { name: 'Administration · Users' })).toHaveCount(0);
    await expect(nav.getByRole('link', { name: 'Administration · Ingestion' })).toHaveCount(0);
    await page.goto('/admin/compliance');
    await expect(page.getByRole('heading', { level: 1, name: /compliance/ })).toBeVisible();
    await expect(page.getByText(/Read-only for your role/).first()).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Data export' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Save destination' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Verify hash chain/ })).toBeDisabled();
    await page.getByRole('tab', { name: 'Retention' }).click();
    await expect(page.getByLabel('Audit (days)')).toBeDisabled();
    await expect(page.getByRole('button', { name: 'Save retention' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Run now' })).toHaveCount(0);
    await page.getByRole('tab', { name: 'Usage metering' }).click();
    await expect(page.getByText('Ingested events', { exact: true })).toBeVisible();
    await page.getByRole('tab', { name: /Portal/ }).click();
    await expect(page.getByRole('switch', { name: /Customers may comment on their cases/ })).toBeDisabled();
    await expect(page.getByRole('alert').filter({ hasText: /Something went wrong|Not permitted/ })).toHaveCount(0);
    await page.goto('/admin/users');
    await expect(page.getByText('Restricted')).toBeVisible();
    await page.goto('/admin/ingestion');
    await expect(page.getByRole('table', { name: 'Dead letters' })).toHaveCount(0);
  });
});

test('customer_viewer: report schedules are refused by the API; the portal metrics read stays allowed', async () => {
  await withTempUser('customer_viewer', async (_e, _p, bearer) => {
    const H = { Authorization: `Bearer ${bearer}` };
    expect((await api.get(`${API}/v1/report-schedules`, { headers: H })).status()).toBe(403);
    expect((await api.get(`${API}/v1/reports/soc-metrics`, { headers: H })).status()).toBe(200);
  });
});

/** Makes sure the tenant has a rule to open: imports one as l2 (the author) when the list is empty. A draft rule stays behind (rules cannot be deleted). */
async function ensureRule() {
  const r = await getOrSkip('/v1/rules', 'l2@acme.test');
  if (((await r.json()).data as unknown[]).length > 0) return;
  const t = await token('l2@acme.test');
  const doc = { title: 'E2E gating rule', id: crypto.randomUUID(), status: 'experimental', author: 'e2e', license: 'DRL-1.1', logsource: { product: 'linux', service: 'auth' }, detection: { selection: { 'SourceIP|cidr': '203.0.113.0/24' }, condition: 'selection' }, level: 'low', tags: ['attack.t1110'] };
  const c = await api.post(`${API}/v1/rules`, { headers: { Authorization: `Bearer ${t}`, 'Idempotency-Key': crypto.randomUUID() }, data: { yaml: JSON.stringify(doc) } });
  expect(c.status(), await c.text()).toBe(201);
}
async function rulesGate(page: Page, email: string, canManage: boolean) {
  await ensureRule();
  await uiLogin(page, email);
  await page.goto('/rules');
  await expect(page.getByRole('heading', { level: 1, name: 'Detection rules' })).toBeVisible();
  const imp = page.getByRole('button', { name: /Import Sigma/ });
  if (canManage) await expect(imp).toBeEnabled();
  else await expect(imp).toBeDisabled();
  await expect(page.getByRole('table', { name: 'Detection rules' })).toBeVisible(); // ensureRule() guarantees one row
  const first = page.getByRole('table', { name: 'Detection rules' }).getByRole('button').first();
  await first.click();
  const dlg = page.getByRole('dialog');
  await expect(dlg.getByRole('button', { name: /Request promotion|Approve promotion/ })).toBeDisabled();
  if (canManage) await expect(dlg.getByRole('button', { name: /Run tests/ })).toBeEnabled();
  else await expect(dlg.getByRole('button', { name: /Run tests/ })).toBeDisabled();
}
test('rules: l1 is read-only (import, test and promote disabled)', async ({ page }) => rulesGate(page, 'l1@acme.test', false));
test('rules: l2 creates and tests but cannot promote', async ({ page }) => rulesGate(page, 'l2@acme.test', true));
