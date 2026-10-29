import { expect, test, type Page } from '@playwright/test';

/** Gap-closure batch against the mock API (src/mocks/gap.ts): dead letters, case tasks, tickets, audit export. */
async function login(page: Page, label: RegExp) {
  await page.goto('/login');
  await page.getByRole('button', { name: label }).first().click({ timeout: 60_000 });
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 60_000 });
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 60_000 });
}
async function nav(page: Page, name: string, heading: string) {
  await page.getByRole('complementary', { name: 'Primary' }).getByRole('link', { name }).click();
  await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible({ timeout: 60_000 });
}
async function openFirstCase(page: Page) {
  await nav(page, 'Cases', 'Cases');
  await page.getByRole('table').getByRole('link').first().click();
  await expect(page.getByRole('region', { name: 'Case summary' })).toBeVisible({ timeout: 60_000 });
}

test.describe('dead letters (admin)', () => {
  test('list, filter, inspect untrusted payload, replay one (sync) and bulk replay by reason with confirmation', async ({ page }) => {
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Ingestion', 'Ingestion');
    const table = page.getByRole('table', { name: 'Dead letters' });
    await expect(table.getByRole('row')).toHaveCount(26); // header + 25 per page
    await expect(page.getByText(/Page 1 of 2/)).toBeVisible();
    await page.getByRole('button', { name: 'Next' }).click();
    await expect(page.getByText(/Page 2 of 2/)).toBeVisible();

    await page.getByLabel('Reason').fill('PARSE_ERROR');
    await expect(table.getByText('PARSE_ERROR').first()).toBeVisible();
    await expect(table.getByText('SCHEMA_INVALID')).toHaveCount(0);

    const first = table.getByRole('row').nth(1);
    await first.getByRole('button', { name: /^Inspect / }).click();
    const drawer = page.getByRole('dialog', { name: /^Dead letter / });
    await expect(drawer.getByRole('region', { name: 'Raw metadata' })).toContainText('payload_sha256');
    const payload = drawer.getByTestId('dead-letter-payload');
    await expect(payload).toContainText('<script>alert(');
    await expect(drawer.locator('script')).toHaveCount(0);
    await expect(drawer.getByText('Untrusted content', { exact: true })).toBeVisible();
    await drawer.getByRole('button', { name: 'Replay' }).click();
    await expect(page.getByText('Processed', { exact: true })).toBeVisible();
    await expect(page.getByText(/1 dead letter processed now: 1 accepted/)).toBeVisible();

    await page.getByRole('button', { name: 'Replay all matching…' }).click();
    const confirm = page.getByRole('dialog', { name: 'Replay dead letters?' });
    await expect(confirm).toContainText('reason PARSE_ERROR');
    await expect(confirm.getByLabel('How many (1–500)')).toHaveValue('100');
    await confirm.getByRole('button', { name: 'Replay' }).click();
    await expect(page.getByText(/dead letters processed now: \d+ accepted/)).toBeVisible();
  });

  test('async intake mode reports "re-queued"; counts-only records cannot be replayed', async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('tp_mock_intake_async', '1'));
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Ingestion', 'Ingestion');
    await page.getByLabel('Reason').fill('CONNECTOR_REJECTED');
    const table = page.getByRole('table', { name: 'Dead letters' });
    await expect(table.getByText('no payload').first()).toBeVisible();
    await expect(table.getByRole('button', { name: /^Replay / }).first()).toBeDisabled();
    await page.getByLabel('Reason').fill('SCHEMA_INVALID');
    await table.getByRole('checkbox', { name: /^Select dlq_/ }).nth(0).check();
    await table.getByRole('checkbox', { name: /^Select dlq_/ }).nth(1).check();
    await page.getByRole('button', { name: 'Replay selected (2)' }).click();
    await page.getByRole('dialog', { name: 'Replay dead letters?' }).getByRole('button', { name: 'Replay' }).click();
    await expect(page.getByText(/2 dead letters re-queued for intake/)).toBeVisible();
  });

  test('non-admins do not see dead letters', async ({ page }) => {
    await login(page, /SOC Manager/);
    await expect(page.getByRole('complementary', { name: 'Primary' }).getByRole('link', { name: 'Administration · Ingestion' })).toHaveCount(0);
    await page.goto('/admin/ingestion');
    await expect(page.getByText(/only administrators can see or replay them/)).toBeVisible({ timeout: 60_000 });
  });
});

test.describe('case tasks and tickets', () => {
  test('create, assign, complete a task; every step lands on the timeline', async ({ page }) => {
    await login(page, /Responder L2/);
    await openFirstCase(page);
    const tasks = page.locator('#tasks');
    await tasks.getByRole('button', { name: 'Task' }).click();
    const dlg = page.getByRole('dialog', { name: 'New task' });
    await dlg.getByLabel('Title').fill('Collect the EDR triage package');
    await dlg.getByLabel('Assignee').selectOption('usr_l2');
    await dlg.getByLabel('Due (optional)').fill('2030-01-01T09:30');
    await dlg.getByRole('button', { name: 'Create task' }).click();
    await expect(page.getByText('Task created')).toBeVisible();
    const item = tasks.getByRole('listitem', { name: 'Task: Collect the EDR triage package' });
    await expect(item).toContainText('Assigned to You');

    await item.getByRole('button', { name: /^Edit task / }).click();
    const ed = page.getByRole('dialog', { name: 'Edit task' });
    await ed.getByLabel('Assignee').selectOption('');
    await ed.getByRole('button', { name: 'Save task' }).click();
    await expect(item).toContainText('Unassigned');

    await item.getByRole('button', { name: /^Complete task / }).click();
    const done = page.getByRole('dialog', { name: 'Complete task' });
    await done.getByLabel('Completion note (optional)').fill('Package attached to the case.');
    await done.getByRole('button', { name: 'Mark done' }).click();
    await expect(item).toContainText('Done');
    await expect(item).toContainText('Note: Package attached to the case.');

    const timeline = page.locator('#timeline');
    await expect(timeline.getByText('Task created')).toBeVisible();
    await expect(timeline.getByText('Task assigned')).toBeVisible();
    await expect(timeline.getByText('Task completed')).toBeVisible();
    await expect(timeline.getByText(/“Collect the EDR triage package” · note: Package attached/)).toBeVisible();
  });

  test('linked tickets panel and ticket deliveries with retry (manager)', async ({ page }) => {
    await login(page, /SOC Manager/);
    await openFirstCase(page);
    const tickets = page.locator('#tickets');
    await expect(tickets.getByRole('link', { name: /SEC-1287/ })).toHaveAttribute('href', 'https://acme.atlassian.net/browse/SEC-1287');
    await nav(page, 'Integrations', 'Integrations');
    const table = page.getByRole('table', { name: 'Ticket deliveries' });
    await expect(table.getByText('Dead').first()).toBeVisible();
    await table.getByRole('button', { name: 'History' }).first().click();
    await expect(page.getByRole('list', { name: /^Attempts for / }).first()).toBeVisible();
    await page.getByRole('button', { name: 'Retry ticket delivery tdl_2' }).click();
    await expect(page.getByText('Delivery re-queued')).toBeVisible();
  });

  test('analysts do not see ticket deliveries; the portal never shows tasks or tickets', async ({ page }) => {
    await login(page, /Analyst L1/);
    await nav(page, 'Integrations', 'Integrations');
    await expect(page.getByRole('table', { name: 'Ticket deliveries' })).toHaveCount(0);
    await page.goto('/login');
    await page.evaluate(() => localStorage.clear());
    await login(page, /Customer \(portal\)/);
    await page.getByRole('navigation', { name: 'Portal' }).getByRole('link', { name: 'Cases' }).click();
    await page.getByRole('table', { name: 'Cases' }).getByRole('link').first().click();
    await expect(page.getByRole('heading', { name: 'Updates' })).toBeVisible();
    await expect(page.getByText(/^Tasks \(/)).toHaveCount(0);
    await expect(page.getByText(/^Tickets \(/)).toHaveCount(0);
  });
});

test('Jira and ServiceNow come through the manifest-driven wizard with their credential hints', async ({ page }) => {
  await login(page, /Platform admin/);
  await nav(page, 'Integrations', 'Integrations');
  await page.getByRole('button', { name: 'Add connector' }).click();
  const w = page.getByRole('dialog', { name: 'Add a connector' });
  await w.getByRole('radio', { name: /^Jira Cloud/ }).click();
  await w.getByRole('button', { name: 'Next' }).click();
  await expect(w.getByRole('heading', { name: 'Response actions' })).toBeVisible();
  await w.getByRole('checkbox', { name: /I have reviewed/ }).check();
  await w.getByRole('button', { name: 'Next' }).click();
  await expect(w.getByLabel('Jira site URL')).toBeVisible();
  await expect(w.getByLabel('Project key')).toBeVisible();
  await expect(w.getByText(/Format: email:api_token/)).toBeVisible();
  await w.getByRole('button', { name: /Back/ }).click();
  await w.getByRole('button', { name: /Back/ }).click();
  await w.getByRole('radio', { name: /^ServiceNow/ }).click();
  await w.getByRole('button', { name: 'Next' }).click();
  await w.getByRole('checkbox', { name: /I have reviewed/ }).check();
  await w.getByRole('button', { name: 'Next' }).click();
  await expect(w.getByLabel('Instance URL')).toBeVisible();
  await expect(w.getByText(/Format: user:password \(auth=basic, an integration user\)/)).toBeVisible();
});

test('audit export downloads JSONL and labels the chain honestly', async ({ page }) => {
  await login(page, /Platform admin/);
  await nav(page, 'Administration · Audit', 'Audit log');
  const dl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export JSONL' }).click();
  expect((await dl).suggestedFilename()).toMatch(/\.jsonl$/);
  const panel = page.getByTestId('export-verification');
  await expect(panel).toContainText(/Complete chain: every event hash recomputes/);
  await expect(panel).toContainText('Events link to each other: Yes');
  // a filtered export is a subset, never "complete"
  await page.getByLabel('Actor').fill('usr_admin');
  const dl2 = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export CSV' }).click();
  expect((await dl2).suggestedFilename()).toMatch(/\.csv$/);
  await expect(panel).toContainText(/Filtered subset/);
  await expect(panel).toContainText('Complete chain: No');
});

test('audit export is hidden from analysts (no audit access)', async ({ page }) => {
  await login(page, /Analyst L1/);
  await nav(page, 'Administration · Audit', 'Audit log');
  await expect(page.getByRole('button', { name: 'Export JSONL' })).toHaveCount(0);
});

test('alert risk score can be reproduced from its recorded inputs', async ({ page }) => {
  await login(page, /Analyst L1/);
  await page.goto('/alerts/al_chain_3');
  await page.getByRole('button', { name: 'Reproduce score' }).click();
  await expect(page.getByText(/Reproduced: the same score under /)).toBeVisible();
});

test.describe('case lifecycle (FR-011)', () => {
  test('severity change needs a reason, previews and then shows the recalculated SLA and a timeline event', async ({ page }) => {
    await login(page, /Responder L2/);
    await openFirstCase(page);
    await page.getByRole('button', { name: 'Change severity' }).click();
    const dlg = page.getByRole('dialog', { name: 'Change severity' });
    await dlg.getByLabel('Severity').selectOption('informational');
    await expect(dlg.getByTestId('sla-preview')).toContainText('168 h');
    const save = dlg.getByRole('button', { name: 'Change severity' });
    await expect(save).toBeDisabled(); // no reason yet
    await dlg.getByLabel('Reason').fill('Confirmed benign after sandbox detonation');
    await save.click();
    await expect(page.getByText('Severity set to Informational')).toBeVisible();
    await expect(page.locator('#timeline').getByText('Severity changed').first()).toBeVisible();
    await expect(page.locator('#timeline').getByText('Confirmed benign after sandbox detonation').first()).toBeVisible();
  });

  test('close needs a reason and warns about open tasks; reopen needs why and starts a fresh SLA', async ({ page }) => {
    await login(page, /Responder L2/);
    await openFirstCase(page);
    await page.locator('#tasks').getByRole('button', { name: 'Task' }).click();
    const t = page.getByRole('dialog', { name: 'New task' });
    await t.getByLabel('Title').fill('Left open on purpose');
    await t.getByRole('button', { name: 'Create task' }).click();
    await expect(page.locator('#tasks').getByRole('listitem', { name: 'Task: Left open on purpose' })).toBeVisible();

    await page.getByRole('button', { name: 'Update status' }).click();
    const dlg = page.getByRole('dialog', { name: 'Update case status' });
    await dlg.getByLabel('Status').selectOption('closed');
    await expect(dlg.getByRole('alert')).toContainText(/open task/);
    const save = dlg.getByRole('button', { name: 'Save' });
    await expect(save).toBeDisabled();
    await dlg.getByLabel(/Closure reason/).fill('Duplicate of another case');
    await save.click();
    await expect(page.getByText(/Note: closed with \d+ open task/)).toBeVisible();

    await page.getByRole('button', { name: /Reopen/ }).click();
    const re = page.getByRole('dialog', { name: 'Reopen or close the case' });
    await expect(re.getByRole('button', { name: 'Save' })).toBeDisabled();
    await re.getByLabel('Why reopen?').fill('The beacon came back');
    await re.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByText('Case reopened')).toBeVisible();
    await expect(page.locator('#timeline').getByText('Case reopened').first()).toBeVisible();
  });

  test('owner picker assigns and unassigns; the timeline records owner changes', async ({ page }) => {
    await login(page, /Responder L2/);
    await openFirstCase(page);
    await page.getByRole('button', { name: 'Change owner' }).click();
    const dlg = page.getByRole('dialog', { name: 'Change owner' });
    await dlg.getByLabel('Owner').selectOption('usr_l2');
    await dlg.getByRole('button', { name: 'Save owner' }).click();
    await expect(page.getByRole('region', { name: 'Case summary' })).toContainText('You');
    await page.getByRole('button', { name: 'Change owner' }).click();
    await page.getByRole('dialog', { name: 'Change owner' }).getByLabel('Owner').selectOption('');
    await page.getByRole('dialog', { name: 'Change owner' }).getByRole('button', { name: 'Save owner' }).click();
    await expect(page.getByText('Owner removed')).toBeVisible();
    await expect(page.locator('#timeline').getByText('Owner changed').first()).toBeVisible();
  });
});

