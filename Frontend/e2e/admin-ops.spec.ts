import { expect, test, type Page } from '@playwright/test';
import { as, goTo, myPermissions, requireLiveStack, signIn, skipIfMissing } from './support/live';

/**
 * Administration and operations screens against the LIVE stack: real API, real database, real scan accounts
 * (<role>@a.scan.example). Each test skips itself when its backend route answers 404 (not shipped). The few tests that
 * write (case lifecycle, tasks) revert what they change and leave only timeline events behind.
 */
requireLiveStack();
test.setTimeout(120_000);
test.use({ trace: 'off' });

test('OIDC config drives the login page', async ({ page }) => {
  await page.goto('/login');
  const r = await (await as(page, 'admin')).get<{ enabled: boolean; local_login_enabled: boolean }>('/v1/auth/oidc/config');
  skipIfMissing(r, 'GET /v1/auth/oidc/config');
  const cfg = r.data!;
  expect(typeof cfg.enabled).toBe('boolean');
  expect(typeof cfg.local_login_enabled).toBe('boolean');
  await page.reload();
  const sso = page.getByRole('button', { name: 'Sign in with SSO' });
  if (cfg.enabled) await expect(sso).toBeVisible({ timeout: 30_000 });
  else await expect(sso).toHaveCount(0);
  if (cfg.local_login_enabled) await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
  else await expect(page.getByText(/Local password sign-in is disabled/)).toBeVisible();
});

test('administration pages render the real data', async ({ page }) => {
  await signIn(page, 'admin');
  const users = await (await as(page, 'admin')).get<{ email: string }[]>('/v1/admin/users');
  skipIfMissing(users, 'GET /v1/admin/users');
  expect(users.status).toBe(200);
  await goTo(page, '/admin/users', /Users/);
  await expect(page.getByRole('table', { name: 'Users' })).toBeVisible();
  const first = users.data?.[0];
  if (first) await expect(page.getByRole('table', { name: 'Users' }).getByText(first.email)).toBeVisible();
  await page.getByRole('tab', { name: 'SCIM tokens' }).click();
  await expect(page.getByRole('heading', { name: 'SCIM 2.0 provisioning' })).toBeVisible();
});

test('notification channels list never returns a secret', async ({ page }) => {
  await signIn(page, 'admin');
  const r = await (await as(page, 'admin')).get('/v1/notification-channels');
  skipIfMissing(r, 'GET /v1/notification-channels');
  expect(r.status).toBe(200);
  // write-only: secrets come back only as *_set flags
  expect(JSON.stringify(r.data)).not.toMatch(/"(secret|smtp_password|webhook_url)":"[^"]/);
  await goTo(page, '/admin/notifications', /Notifications/);
  await expect(page.getByRole('table', { name: 'Notification deliveries' })).toBeVisible();
});

test('compliance: sink status, retention, metering', async ({ page }) => {
  await signIn(page, 'admin');
  skipIfMissing(await (await as(page, 'admin')).get('/v1/admin/retention'), 'GET /v1/admin/retention');
  await goTo(page, '/admin/compliance', /compliance/i);
  await page.getByRole('tab', { name: 'Retention' }).click();
  await expect(page.getByLabel('Audit (days)')).toBeVisible();
  await page.getByRole('tab', { name: 'Usage metering' }).click();
  await expect(page.getByText('Ingested events', { exact: true })).toBeVisible();
});

test('connector setup wizard reads the manifests', async ({ page }) => {
  await signIn(page, 'admin');
  const r = await (await as(page, 'admin')).get<{ type: string; title?: string; name?: string }[]>('/v1/connector-types');
  skipIfMissing(r, 'GET /v1/connector-types');
  const types = (r.data ?? []).map((x) => ({ type: x.type, name: x.title ?? x.name ?? x.type }));
  test.skip(!types.some((t) => t.type === 'wazuh' || t.type === 'elastic'), 'no Wazuh/Elastic manifest from the API');
  await goTo(page, '/integrations', /Integrations/);
  await page.getByRole('button', { name: 'Add connector' }).click();
  const w = page.getByRole('dialog', { name: 'Add a connector' });
  // Pick a type whose title is not the start of another type's title (the API now serves both "Wazuh intake" and "Wazuh active
  // response", so a bare /^Wazuh/ matches two radios and Playwright's strict mode refuses it).
  const unique = (x: { type: string; name: string }) => !types.some((y) => y.type !== x.type && y.name.startsWith(x.name));
  const t = types.find((x) => x.type === 'wazuh' && unique(x)) ?? types.find((x) => x.type === 'elastic' && unique(x)) ?? types.find((x) => x.type === 'wazuh') ?? types.find((x) => x.type === 'elastic')!;
  await w.getByRole('radio', { name: new RegExp(`^${t.name}`) }).first().click(); // titles are plain words: no regex escaping needed
  await w.getByRole('button', { name: 'Next' }).click();
  await expect(w.getByRole('heading', { name: 'Required scopes' })).toBeVisible();
  await expect(w.getByText(/Licensing:/)).toBeVisible();
  await w.getByRole('button', { name: /Back/ }).click();
  await page.keyboard.press('Escape'); // nothing is created
});

test('detection rules list', async ({ page }) => {
  await signIn(page, 'manager');
  skipIfMissing(await (await as(page, 'manager')).get('/v1/rules'), 'GET /v1/rules');
  await goTo(page, '/rules', /Detection rules/);
});

test('report export as PDF', async ({ page }) => {
  await page.goto('/login');
  const m = await as(page, 'manager');
  const r = await m.get<{ id: string; status: string }[]>('/v1/reports');
  skipIfMissing(r, 'GET /v1/reports');
  const ready = (r.data ?? []).find((x) => x.status === 'ready');
  test.skip(!ready, 'no ready report in this tenant');
  const pdf = await m.raw(`/v1/reports/${ready!.id}/export?format=pdf`);
  test.skip(pdf.status === 422 || pdf.status === 400, `PDF format not supported by the API (${pdf.status})`);
  expect(pdf.status).toBe(200);
  expect(pdf.contentType).toContain('application/pdf');
  expect(pdf.head.startsWith('%PDF-')).toBe(true);
});

test('customer portal for the customer_viewer account', async ({ page }) => {
  await signIn(page, 'viewer');
  await expect(page).toHaveURL(/\/portal/);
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
});

test('retention runs, exports and portal settings render', async ({ page }) => {
  await signIn(page, 'admin');
  const a = await as(page, 'admin');
  const runs = await a.get('/v1/admin/retention/runs');
  skipIfMissing(runs, 'GET /v1/admin/retention/runs');
  expect(runs.status).toBe(200);
  const portal = await a.get<{ comments_enabled: boolean }>('/v1/admin/portal');
  skipIfMissing(portal, 'GET /v1/admin/portal');
  expect(typeof portal.data!.comments_enabled).toBe('boolean');
  await goTo(page, '/admin/compliance', /compliance/i);
  await page.getByRole('tab', { name: 'Retention' }).click();
  await expect(page.getByRole('table', { name: 'Retention runs' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Run now' })).toBeVisible();
  await page.getByRole('tab', { name: 'Data export' }).click();
  await expect(page.getByRole('button', { name: 'Start full export' })).toBeVisible();
  await goTo(page, '/admin/users', /Users/);
  await page.getByRole('tab', { name: 'Customer portal' }).click();
  await expect(page.getByRole('switch', { name: /Customers may comment on their cases/ })).toBeVisible();
});

test('dead letters list and inspect (admin)', async ({ page }) => {
  await signIn(page, 'admin');
  const r = await (await as(page, 'admin')).get<{ id: string }[]>('/v1/admin/dead-letters?limit=5');
  skipIfMissing(r, 'GET /v1/admin/dead-letters');
  expect(r.status, JSON.stringify(r.error)).toBe(200);
  await goTo(page, '/admin/ingestion', /Ingestion/);
  if (!r.data?.length) {
    await expect(page.getByText('No dead letters')).toBeVisible();
    return;
  }
  await page.getByRole('table', { name: 'Dead letters' }).getByRole('button', { name: /^Inspect / }).first().click();
  await expect(page.getByRole('dialog', { name: /^Dead letter / }).getByText('Untrusted content', { exact: true })).toBeVisible();
});

test('dead letters stay admin only, reads included (API role gate)', async ({ page }) => {
  await page.goto('/login');
  skipIfMissing(await (await as(page, 'admin')).get('/v1/admin/dead-letters?limit=1'), 'GET /v1/admin/dead-letters');
  for (const role of ['manager', 'responder', 'analyst', 'auditor'] as const) {
    expect((await (await as(page, role)).get('/v1/admin/dead-letters?limit=1')).status, role).toBe(403);
  }
});

/** First case of the tenant in one of the open states, as seen by the responder. */
async function openCase(page: Page) {
  const r = await (await as(page, 'responder')).get<{ id: string; status: string; severity: string }[]>('/v1/cases?limit=50');
  return (r.data ?? []).find((c) => ['open', 'in_progress'].includes(c.status)) ?? null;
}

test('case tasks: create and complete on an open case (leaves one completed E2E task; tasks cannot be deleted)', async ({ page }) => {
  await page.goto('/login');
  const c = await openCase(page);
  test.skip(!c, 'no open case in this tenant');
  skipIfMissing(await (await as(page, 'responder')).get(`/v1/cases/${c!.id}/tasks`), 'GET /v1/cases/{id}/tasks');
  await signIn(page, 'responder');
  await page.goto(`/cases/${c!.id}`);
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

test('case lifecycle: severity needs a reason (422 without), change and revert with reasons, owner assign and unassign', async ({ page }) => {
  await page.goto('/login');
  const c = await openCase(page);
  test.skip(!c, 'no open case in this tenant');
  const next = c!.severity === 'low' ? 'medium' : 'low';
  const bad = await (await as(page, 'responder')).patch(`/v1/cases/${c!.id}`, { severity: next });
  skipIfMissing(bad, 'PATCH /v1/cases/{id}');
  expect(bad.status, 'a severity change without a reason is refused').toBe(422);

  await signIn(page, 'responder');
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

  // owner picker: change the owner, then restore the original owner (the signed-in responder's own id is the alternative)
  const me = (await (await as(page, 'responder')).get<{ user: { id: string } }>('/v1/me')).data!.user.id;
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
  const other = original === me ? '' : me;
  await setOwner(other, other ? /Owner set to/ : /Owner removed/);
  await expect(page.locator('#timeline').getByText('Owner changed').first()).toBeVisible();
  await setOwner(original, original ? /Owner set to/ : /Owner removed/);
});

test('case close and reopen both require a reason (API), reopen restarts the SLA', async ({ page }) => {
  await page.goto('/login');
  const c = await openCase(page);
  test.skip(!c, 'no open case in this tenant');
  const r = await as(page, 'responder');
  const noReason = await r.patch(`/v1/cases/${c!.id}`, { status: 'closed' });
  skipIfMissing(noReason, 'PATCH /v1/cases/{id}');
  expect([409, 422], 'close without a reason is refused (the state machine answers 409, the reason check 422)').toContain(noReason.status);
  const closed = await r.patch(`/v1/cases/${c!.id}`, { status: 'closed', closure_reason: 'E2E close', reason: 'E2E close' });
  expect(closed.status, JSON.stringify(closed.error)).toBeLessThan(300);
  expect((await r.patch(`/v1/cases/${c!.id}`, { status: 'in_progress' })).status, 'reopen without a reason is refused').toBe(422);
  const reopened = await r.patch<{ status: string; sla_due_at: string; timeline: { event_type: string }[] }>(`/v1/cases/${c!.id}`, { status: 'in_progress', reason: 'E2E reopen' });
  expect(reopened.status, JSON.stringify(reopened.error)).toBeLessThan(300);
  const body = reopened.data!;
  expect(body.status).toBe('in_progress');
  expect(+new Date(body.sla_due_at)).toBeGreaterThan(Date.now());
  expect(body.timeline.some((e) => e.event_type === 'reopened')).toBe(true);
});

test('close and reopen from the UI with reasons and the open-task warning', async ({ page }) => {
  await page.goto('/login');
  const c = await openCase(page);
  test.skip(!c, 'no open case in this tenant');
  skipIfMissing(await (await as(page, 'responder')).get(`/v1/cases/${c!.id}/tasks`), 'GET /v1/cases/{id}/tasks');
  await signIn(page, 'responder');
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
  await page.goto('/login');
  const probe = await (await as(page, 'manager')).raw('/v1/audit-events/export?format=jsonl&limit=5');
  skipIfMissing(probe, 'GET /v1/audit-events/export');
  expect(probe.status, probe.text.slice(0, 200)).toBe(200);
  const lines = probe.text.trim().split('\n');
  expect(JSON.parse(lines.at(-1)!)._chain).toMatchObject({ count: 5, event_hashes_valid: true, complete_chain: false });
  expect((await (await as(page, 'analyst')).raw('/v1/audit-events/export?format=csv')).status).toBe(403);

  await signIn(page, 'manager');
  await goTo(page, '/admin/audit', /Audit/);
  const dl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export JSONL' }).click();
  expect((await dl).suggestedFilename()).toMatch(/\.jsonl$/);
  const panel = page.getByTestId('export-verification');
  await expect(panel).toBeVisible();
  await expect(panel).toContainText('Event hashes recompute: Yes');
  await page.getByLabel('Actor').fill((await (await as(page, 'manager')).get<{ user: { id: string } }>('/v1/me')).data!.user.id);
  const dl2 = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export CSV' }).click();
  expect((await dl2).suggestedFilename()).toMatch(/\.csv$/);
  await expect(panel).toContainText(/Filtered subset/);
  await expect(panel).toContainText('Complete chain: No');
});

test('alert risk score can be reproduced (read-only)', async ({ page }) => {
  await page.goto('/login');
  const a = await as(page, 'responder');
  const id = (await a.get<{ id: string }[]>('/v1/alerts?limit=1')).data?.[0]?.id;
  test.skip(!id, 'no alerts in this tenant');
  const r = await a.get(`/v1/alerts/${id}/score/reproduce`);
  skipIfMissing(r, 'GET /v1/alerts/{id}/score/reproduce');
  expect(r.status, JSON.stringify(r.error)).toBe(200);
  await signIn(page, 'responder');
  await page.goto(`/alerts/${id}`);
  await page.getByRole('button', { name: 'Reproduce score' }).click();
  await expect(page.getByText(/Reproduced: the same score under |Differs in \d+ fields?|no longer available/)).toBeVisible();
});

test('auditor: admin settings are visible read-only; exports, SCIM, dead letters and raw evidence stay hidden', async ({ page }) => {
  await page.goto('/login');
  const a = await as(page, 'auditor');
  for (const p of ['/v1/admin/audit-sink', '/v1/admin/retention', '/v1/admin/retention/runs', '/v1/admin/portal', '/v1/admin/scoring', '/v1/usage/metering']) {
    expect((await a.get(p)).status, `auditor GET ${p}`).toBe(200);
  }
  for (const p of ['/v1/admin/exports', '/v1/admin/scim/tokens', '/v1/admin/dead-letters', '/v1/admin/users']) {
    expect((await a.get(p)).status, `auditor GET ${p}`).toBe(403);
  }
  await signIn(page, 'auditor');
  const nav = page.getByRole('complementary', { name: 'Primary' });
  await expect(nav.getByRole('link', { name: 'Administration · Compliance' })).toBeVisible();
  await expect(nav.getByRole('link', { name: 'Administration · Users' })).toHaveCount(0);
  await expect(nav.getByRole('link', { name: 'Administration · Ingestion' })).toHaveCount(0);
  await goTo(page, '/admin/compliance', /compliance/i);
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
  await goTo(page, '/admin/users', /Users/);
  await expect(page.getByText('Restricted')).toBeVisible();
  await goTo(page, '/admin/ingestion', /Ingestion/);
  await expect(page.getByRole('table', { name: 'Dead letters' })).toHaveCount(0);
});

test('customer_viewer: report schedules are refused by the API; the portal metrics read stays allowed', async ({ page }) => {
  await page.goto('/login');
  const v = await as(page, 'viewer');
  expect((await v.get('/v1/report-schedules')).status).toBe(403);
  expect((await v.get('/v1/reports/soc-metrics')).status).toBe(200);
});

/** Rules: a row must exist to open (the test skips otherwise; this suite does not create rules in a shared tenant). */
async function rulesGate(page: Page, role: 'analyst' | 'responder', canManage: boolean) {
  await page.goto('/login');
  const rules = await (await as(page, role)).get<unknown[]>('/v1/rules');
  skipIfMissing(rules, 'GET /v1/rules');
  test.skip(!rules.data?.length, 'no detection rule in this tenant to open');
  await signIn(page, role);
  await goTo(page, '/rules', /Detection rules/);
  const imp = page.getByRole('button', { name: /Import Sigma/ });
  if (canManage) await expect(imp).toBeEnabled();
  else await expect(imp).toBeDisabled();
  await page.getByRole('table', { name: 'Detection rules' }).getByRole('button').first().click();
  const dlg = page.getByRole('dialog');
  await expect(dlg.getByRole('button', { name: /Request promotion|Approve promotion/ })).toBeDisabled();
  if (canManage) await expect(dlg.getByRole('button', { name: /Run tests/ })).toBeEnabled();
  else await expect(dlg.getByRole('button', { name: /Run tests/ })).toBeDisabled();
  expect((await myPermissions(page)).permissions.includes('rules:manage')).toBe(canManage);
}
test('rules: analyst is read-only (import, test and promote disabled)', async ({ page }) => rulesGate(page, 'analyst', false));
test('rules: responder creates and tests but cannot promote', async ({ page }) => rulesGate(page, 'responder', true));
