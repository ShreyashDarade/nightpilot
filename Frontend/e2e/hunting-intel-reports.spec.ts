import { expect, test } from '@playwright/test';
import { as, requireLiveStack, signIn } from './support/live';
import { ingestOwnAlert, type OwnAlert } from './support/ingest';

/**
 * Threat hunting and report schedules against the LIVE stack. The hunt searches events this spec ingested itself through the real
 * ingest API (a user unique to the run), so it has real rows to find and is repeatable without a reseed.
 */
requireLiveStack();
test.setTimeout(240_000);
test.use({ trace: 'off' });

let own: OwnAlert;
test.beforeAll(async ({ browser }) => {
  const page = await browser.newPage({ baseURL: process.env.E2E_BASE_URL, ignoreHTTPSErrors: true });
  try {
    await page.goto('/login');
    own = await ingestOwnAlert(page);
  } finally {
    await page.close();
  }
});

test('hunting: build, run, save, execute, then reopen a stored run from history', async ({ page }) => {
  const huntName = `E2E ${own.user}`;
  await signIn(page, 'responder');
  await page.goto('/hunting');
  await expect(page.getByText('Filters define what is searched.')).toBeVisible();

  // build: the run's own user, grouped by event type, over 7 days
  await page.getByRole('textbox', { name: 'User', exact: true }).fill(own.user);
  await page.getByRole('radio', { name: '7d' }).click();
  await page.getByLabel('Group by').selectOption('event_type');
  // a bad limit is caught before anything is sent
  await page.getByLabel(/Row limit/).fill('900');
  await page.getByRole('button', { name: 'Run hunt' }).click();
  await expect(page.getByText('Limit must be between 1 and 500.')).toBeVisible();
  await page.getByLabel(/Row limit/).fill('100');

  // run: real events, real rows
  await page.getByRole('button', { name: 'Run hunt' }).click();
  const results = page.locator('#results');
  await expect(results.getByText('Live run')).toBeVisible({ timeout: 60_000 });
  await expect(results.getByText('Ad-hoc query')).toBeVisible();
  await expect(results.getByRole('heading', { name: /Grouped by event_type/ })).toBeVisible();
  const rows = results.getByRole('table', { name: 'Hunt results' }).locator('tbody tr');
  await expect(rows.first()).toBeVisible();
  expect(await rows.count()).toBeGreaterThan(0);
  // a row opens the event drawer with mono fields and pivots
  await rows.first().click();
  await expect(page.getByRole('dialog')).toContainText('Raw event');
  await page.keyboard.press('Escape');

  // save as a new hunt, then prove it through the API
  await page.getByRole('button', { name: 'Save hunt' }).click();
  const dlg = page.getByRole('dialog', { name: 'Save hunt' });
  await dlg.getByLabel('Name').fill(huntName);
  await dlg.getByRole('radio', { name: 'Private to me' }).click();
  await dlg.getByRole('button', { name: 'Save hunt' }).click();
  await expect(page.getByText('Hunt saved')).toBeVisible();
  const responder = await as(page, 'responder');
  const hunts = (await responder.get<{ id: string; name: string; version?: number }[]>('/v1/hunts')).data ?? [];
  expect(hunts.find((h) => h.name === huntName), 'the saved hunt is on the API').toBeTruthy();

  // execute the saved hunt
  const saved = page.locator('#saved').getByRole('listitem').filter({ hasText: huntName });
  await expect(saved).toContainText('Private');
  await saved.getByRole('button', { name: new RegExp(`Execute ${huntName}`) }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Execute' }).click();
  await expect(results.getByText(new RegExp(`Saved hunt\\s+${huntName}\\s+v1`))).toBeVisible({ timeout: 60_000 });

  // save as new version from the loaded hunt
  await saved.getByRole('button', { name: 'Load' }).click();
  await page.getByRole('button', { name: 'Save as new version' }).click();
  await page.getByRole('dialog', { name: 'Save as new version' }).getByRole('button', { name: 'Save version' }).click();
  await expect(page.getByText('Saved as version 2')).toBeVisible();
  await saved.getByRole('button', { name: 'Versions' }).click();
  await expect(saved.getByRole('list', { name: 'Version history' }).getByRole('listitem')).toHaveCount(2);

  // history: reopen the first ad-hoc run: stored, not re-run, with fingerprint and window
  const history = page.locator('#history');
  await history.getByRole('button', { name: /Ad-hoc query/ }).first().click();
  await expect(results.getByText('Stored result · not re-run')).toBeVisible();
  await expect(results.getByText('Fingerprint', { exact: true })).toBeVisible();

  // export the evidence bundle
  const dl = page.waitForEvent('download');
  await results.getByRole('button', { name: 'Export evidence bundle' }).click();
  expect((await dl).suggestedFilename()).toMatch(/^hunt-evidence-hex_.*\.json$/);
});

test('reports: a SOC manager creates, disables and runs a schedule', async ({ page }) => {
  const title = `E2E weekly ${Date.now()}`;
  await signIn(page, 'manager');
  await page.goto('/reports?tab=schedules');
  await page.getByRole('button', { name: 'New schedule' }).click();
  await page.getByLabel('Title').fill(title);
  await page.getByLabel('Recipients').fill('not-an-email');
  await expect(page.getByText('not-an-email is not an email address.')).toBeVisible();
  await page.getByLabel('Recipients').fill('soc@a.scan.example');
  await page.getByRole('button', { name: 'Create schedule' }).click();
  await expect(page.getByText('Schedule created')).toBeVisible();
  const manager = await as(page, 'manager');
  const sched = async () => ((await manager.get<{ id: string; title: string; enabled: boolean; last_report_id?: string | null }[]>('/v1/report-schedules')).data ?? []).find((s) => s.title === title);
  expect((await sched())?.enabled, 'the schedule exists and is enabled on the API').toBe(true);

  const card = page.getByRole('listitem').filter({ hasText: title });
  await card.getByRole('button', { name: 'Disable' }).click();
  await expect(card.getByText('Disabled')).toBeVisible();
  await expect.poll(async () => (await sched())?.enabled, { timeout: 20_000 }).toBe(false);

  await card.getByRole('button', { name: 'Run now' }).click();
  await expect(page.getByText('Report started')).toBeVisible();
  await expect(card.getByRole('link', { name: 'view report' })).toBeVisible({ timeout: 90_000 });
});
