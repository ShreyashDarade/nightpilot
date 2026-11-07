import { expect, test, type Page } from '@playwright/test';

/** Phase 2 against the mock API (fixture-backed, see src/mocks/hunting-intel-reports.ts). */
async function login(page: Page, label: RegExp) {
  await page.goto('/login');
  await page.getByRole('button', { name: label }).first().click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible({ timeout: 45_000 });
}
/** First visit to a lazy route compiles it in dev: wait for the page's own request and heading, generously. */
async function openLazy(page: Page, path: string, api: string | RegExp, heading: string | RegExp) {
  const res = page.waitForResponse((r) => (typeof api === 'string' ? r.url().includes(api) : api.test(r.url())) && r.ok(), { timeout: 60_000 });
  await page.goto(path);
  await expect(page.getByRole('heading', { name: heading, exact: typeof heading === 'string' })).toBeVisible({ timeout: 60_000 });
  await res;
}

test('nav has real entries for hunting, intel and reports and nothing marked coming soon', async ({ page }) => {
  await login(page, /Responder L2/);
  const nav = page.getByRole('complementary', { name: 'Primary' });
  await expect(nav.getByRole('link', { name: 'Threat hunting' })).toBeVisible();
  await expect(nav.getByRole('link', { name: 'Intelligence' })).toBeVisible();
  await expect(nav.getByRole('link', { name: 'Reports' })).toBeVisible();
  await expect(nav.getByText(/coming soon|^soon$/i)).toHaveCount(0);
  // command palette reaches them too
  await page.keyboard.press('Control+k');
  await page.getByPlaceholder(/Type a command/).fill('threat hunting');
  await page.getByRole('option', { name: /Threat hunting/ }).click();
  await expect(page.getByRole('heading', { name: 'Hunt', exact: true })).toBeVisible();
});

test('hunting: build, run, save, execute, then reopen a stored run from history', async ({ page }) => {
  await login(page, /Responder L2/);
  await page.goto('/hunting');
  await expect(page.getByText('Filters define what is searched.')).toBeVisible();

  // build: user scope + group by event type over 7 days
  await page.getByRole('textbox', { name: 'User', exact: true }).fill('bob.smith');
  await page.getByRole('radio', { name: '7d' }).click();
  await page.getByLabel('Group by').selectOption('event_type');
  // a bad limit is caught before anything is sent
  await page.getByLabel(/Row limit/).fill('900');
  await page.getByRole('button', { name: 'Run hunt' }).click();
  await expect(page.getByText('Limit must be between 1 and 500.')).toBeVisible();
  await page.getByLabel(/Row limit/).fill('100');

  // run
  await page.getByRole('button', { name: 'Run hunt' }).click();
  const results = page.locator('#results');
  await expect(results.getByText('Live run')).toBeVisible();
  await expect(results.getByText('Ad-hoc query')).toBeVisible();
  await expect(results.getByRole('heading', { name: /Grouped by event_type/ })).toBeVisible();
  const rows = results.getByRole('table', { name: 'Hunt results' }).locator('tbody tr');
  await expect(rows.first()).toBeVisible();
  expect(await rows.count()).toBeGreaterThan(0);
  // a row opens the event drawer with mono fields and pivots
  await rows.first().click();
  await expect(page.getByRole('dialog')).toContainText('Raw event');
  await page.keyboard.press('Escape');

  // save as a new hunt
  await page.getByRole('button', { name: 'Save hunt' }).click();
  const dlg = page.getByRole('dialog', { name: 'Save hunt' });
  await dlg.getByLabel('Name').fill('E2E bob.smith activity');
  await dlg.getByRole('radio', { name: 'Private to me' }).click();
  await dlg.getByRole('button', { name: 'Save hunt' }).click();
  await expect(page.getByText('Hunt saved')).toBeVisible();

  // execute the saved hunt
  const saved = page.locator('#saved').getByRole('listitem').filter({ hasText: 'E2E bob.smith activity' });
  await expect(saved).toContainText('Private');
  await saved.getByRole('button', { name: /Execute E2E bob.smith activity/ }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Execute' }).click();
  await expect(results.getByText(/Saved hunt\s+E2E bob.smith activity\s+v1/)).toBeVisible();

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

test('hunting: AI suggestion loads into the builder and never runs by itself', async ({ page }) => {
  await login(page, /Analyst L1/);
  await openLazy(page, '/hunting', '/v1/hunts/suggestions', 'Hunt');
  const sug = page.locator('#suggestions');
  await expect(sug.getByText('AI · generated')).toBeVisible();
  const load = sug.getByRole('button', { name: /Load suggestion into builder/ }).first();
  await expect(load).toBeEnabled({ timeout: 30_000 });
  await load.click();
  await expect(page.getByText('Suggestion loaded into the builder')).toBeVisible({ timeout: 20_000 });
  await expect(page.locator('#builder').getByText('From AI suggestion')).toBeVisible();
  await expect(page.locator('#results').getByText('Run a hunt to see events')).toBeVisible();
  // L1 can run but not save
  await expect(page.getByRole('button', { name: 'Save hunt' })).toBeDisabled();
});

test('intel: IOC lookup with detected type, verdict caveat, observations and sightings', async ({ page }) => {
  await login(page, /Analyst L1/);
  await page.goto('/intel');
  const box = page.getByRole('textbox', { name: 'Indicator' });
  await expect(box).toBeEditable({ timeout: 60_000 }); // lazy route compile on first visit
  await box.fill('203[.]0[.]113[.]77');
  await expect(page.getByText('Detected: IP address')).toBeVisible();
  const looked = page.waitForResponse((r) => r.url().includes('/v1/intel/lookup') && r.ok(), { timeout: 30_000 });
  await page.getByRole('button', { name: 'Look up' }).click();
  await looked;
  const res = page.locator('#lookup-result');
  await expect(res.getByText('Known malicious')).toBeVisible({ timeout: 20_000 });
  await expect(res.getByText('display aid, not proof')).toBeVisible();
  await expect(res.getByRole('table', { name: 'Intel observations' }).locator('tbody tr')).not.toHaveCount(0);
  await expect(res.getByText(/TLP:/).first()).toBeVisible();
  await expect(res.getByText('Sources checked:')).toBeVisible();

  // unknown indicator: no intel is not proof of safety
  await box.fill('203.0.113.250');
  const looked2 = page.waitForResponse((r) => r.url().includes('indicator=203.0.113.250') && r.ok(), { timeout: 30_000 });
  await page.getByRole('button', { name: 'Look up' }).click();
  await looked2;
  await expect(res.getByText('No intel', { exact: true })).toBeVisible({ timeout: 20_000 });
  await expect(res.getByText(/not evidence that it is safe/)).toBeVisible();

  // ATT&CK matrix + detail drawer
  await page.getByRole('tab', { name: /ATT&CK/ }).click();
  await expect(page.getByRole('list', { name: 'ATT&CK matrix by tactic' })).toBeVisible();
  await page.getByRole('button', { name: /^T1059\.001 PowerShell/ }).click();
  await expect(page.getByRole('dialog')).toContainText('MITRE ATT&CK reference');

  await page.keyboard.press('Escape');
  // assets → detail with vulnerabilities
  await page.getByRole('tab', { name: 'Assets' }).click();
  await page.getByRole('button', { name: 'Open asset acme-dc-01' }).click();
  await expect(page.getByRole('dialog')).toContainText('CVE-2020-1472');
  await page.keyboard.press('Escape');
  await page.getByRole('tab', { name: 'Vulnerabilities' }).click();
  await expect(page.getByText('Known exploited').first()).toBeVisible();
});

test('reports: metrics dashboard, generate, view verified summary with citation chips, export', async ({ page }) => {
  await login(page, /Responder L2/);
  await page.goto('/reports');
  await expect(page.getByText('Alerts ingested').first()).toBeVisible();
  await expect(page.getByText('Time to triage p50 / p90')).toBeVisible();

  await page.getByRole('button', { name: 'Generate report' }).click();
  const dlg = page.getByRole('dialog', { name: 'Generate a report' });
  await dlg.getByRole('radio', { name: /Incident/ }).click();
  await expect(dlg.getByRole('button', { name: 'Generate' })).toBeDisabled(); // incident needs a case
  await dlg.getByRole('radio', { name: /SOC metrics/ }).click();
  await dlg.getByRole('button', { name: 'Generate' }).click();

  await expect(page.getByText('Generating report')).toBeVisible();
  const summary = page.locator('#ai-summary');
  await expect(summary).toBeVisible({ timeout: 15_000 });
  await expect(summary.getByText('AI · generated')).toBeVisible();
  await expect(summary.getByText(/Verified · citations/)).toBeVisible();
  const chip = summary.getByRole('button', { name: /^Citation: metrics\.alerts_ingested = / }).first();
  await expect(chip).toBeVisible();
  await chip.click();
  await expect(summary.getByText('Cited values')).toBeVisible();
  await expect(page.getByText('Content hash (sha256)')).toBeVisible();

  const dl = page.waitForEvent('download');
  await page.getByRole('button', { name: 'JSON' }).click();
  expect((await dl).suggestedFilename()).toMatch(/^rpt_.*\.json$/);
  const dl2 = page.waitForEvent('download');
  await page.getByRole('button', { name: 'CSV' }).click();
  expect((await dl2).suggestedFilename()).toMatch(/\.csv$/);
  const popup = page.waitForEvent('popup');
  await page.getByRole('button', { name: /HTML/ }).click();
  await (await popup).waitForLoadState();

  // L2 sees schedules but not their controls
  await page.goto('/reports?tab=schedules');
  await expect(page.getByText(/Delivery isn’t sent in Phase 1/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'New schedule' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Run now' })).toHaveCount(0);
});

test('reports: a SOC manager creates, disables and runs a schedule', async ({ page }) => {
  await login(page, /SOC Manager/);
  await page.goto('/reports?tab=schedules');
  await page.getByRole('button', { name: 'New schedule' }).click();
  await page.getByLabel('Title').fill('E2E weekly');
  await page.getByLabel('Recipients').fill('not-an-email');
  await expect(page.getByText('not-an-email is not an email address.')).toBeVisible();
  await page.getByLabel('Recipients').fill('soc@acme.test');
  await page.getByRole('button', { name: 'Create schedule' }).click();
  await expect(page.getByText('Schedule created')).toBeVisible();
  const card = page.getByRole('listitem').filter({ hasText: 'E2E weekly' });
  await card.getByRole('button', { name: 'Disable' }).click();
  await expect(card.getByText('Disabled')).toBeVisible();
  await card.getByRole('button', { name: 'Run now' }).click();
  await expect(page.getByText('Report started')).toBeVisible();
  await expect(card.getByRole('link', { name: 'view report' })).toBeVisible();
});
