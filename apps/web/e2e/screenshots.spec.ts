import { expect, test, type Page } from '@playwright/test';

/**
 * Re-shoots docs/screenshots (dark, 1440x900) against the mock API. Opt-in so normal runs don't rewrite images:
 *   E2E_SHOTS=1 npx playwright test e2e/screenshots.spec.ts
 */
test.skip(!process.env.E2E_SHOTS, 'set E2E_SHOTS=1 to re-shoot docs/screenshots');
test.use({ viewport: { width: 1440, height: 900 }, colorScheme: 'dark', reducedMotion: 'reduce' });

const dir = 'docs/screenshots';
async function login(page: Page, label: RegExp) {
  await page.addInitScript(() => localStorage.setItem('tp_theme', 'dark'));
  await page.goto('/login');
  await page.getByRole('button', { name: label }).first().click();
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}
const settle = (page: Page) => page.waitForTimeout(700);

test('threat hunting', async ({ page }) => {
  await login(page, /Responder L2/);
  await page.goto('/hunting');
  await page.getByRole('textbox', { name: 'User', exact: true }).fill('bob.smith');
  await page.getByRole('radio', { name: '7d' }).click();
  await page.getByLabel('Group by').selectOption('event_type');
  await page.getByRole('button', { name: 'Run hunt' }).click();
  await expect(page.locator('#results').getByText('Live run')).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 0));
  await settle(page);
  await page.screenshot({ path: `${dir}/10-threat-hunting.png` });
  await page.locator('#results').scrollIntoViewIfNeeded();
  await settle(page);
  await page.screenshot({ path: `${dir}/11-hunt-results.png` });
});

test('intelligence', async ({ page }) => {
  await login(page, /Analyst L1/);
  await page.goto('/intel?tab=lookup&ioc=198.51.100.23');
  await expect(page.locator('#lookup-result').getByText('Known malicious')).toBeVisible();
  await settle(page);
  await page.screenshot({ path: `${dir}/12-intel-ioc-lookup.png` });
  await page.goto('/intel?tab=techniques');
  await expect(page.getByRole('list', { name: 'ATT&CK matrix by tactic' })).toBeVisible();
  await settle(page);
  await page.screenshot({ path: `${dir}/13-intel-attack-matrix.png` });
  await page.goto('/intel?tab=vulnerabilities');
  await expect(page.getByText('Known exploited').first()).toBeVisible();
  await settle(page);
  await page.screenshot({ path: `${dir}/14-intel-vulnerabilities.png` });
});

test('reports', async ({ page }) => {
  await login(page, /SOC Manager/);
  await page.goto('/reports');
  await expect(page.getByText('Time to triage p50 / p90')).toBeVisible();
  await settle(page);
  await page.screenshot({ path: `${dir}/15-reports-soc-metrics.png` });
  await page.goto('/reports?tab=reports');
  await page.getByRole('link', { name: /^Executive summary/ }).first().click();
  await expect(page.locator('#ai-summary')).toBeVisible();
  await settle(page);
  await page.screenshot({ path: `${dir}/16-report-viewer.png` });
  await page.goto('/reports?tab=schedules');
  await expect(page.getByText(/Delivery isn’t sent in Phase 1/)).toBeVisible();
  await settle(page);
  await page.screenshot({ path: `${dir}/17-report-schedules.png` });
});

test('approval queue (contrast fix)', async ({ page }) => {
  await login(page, /Platform admin/);
  await page.goto('/automation');
  await expect(page.getByRole('heading', { name: /Isolate host/ }).first()).toBeVisible();
  await settle(page);
  await page.screenshot({ path: `${dir}/04-approval-gate.png` });
});
