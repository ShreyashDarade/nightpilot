import { expect, test, type Page } from '@playwright/test';

/**
 * Phase 4 screenshots (dark, 1440x900) plus a light-theme pass over every main page, against the mock API.
 * Opt-in so normal runs don't rewrite images:  E2E_SHOTS=1 npx playwright test e2e/screenshots-theme-tour.spec.ts
 */
test.skip(!process.env.E2E_SHOTS, 'set E2E_SHOTS=1 to re-shoot docs/screenshots');
test.use({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' });

const dir = 'docs/screenshots';
async function login(page: Page, label: RegExp, theme: 'dark' | 'light' = 'dark') {
  await page.addInitScript((t) => localStorage.setItem('tp_theme', t), theme);
  await page.goto('/login');
  await page.getByRole('button', { name: label }).first().click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 60_000 }); // the login page has an h1 too
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 60_000 });
}
/** Client-side navigation keeps in-memory mock state between shots. */
async function go(page: Page, path: string, h: RegExp) {
  await page.evaluate((to) => {
    history.pushState(null, '', to);
    dispatchEvent(new PopStateEvent('popstate'));
  }, path);
  await expect(page.getByRole('heading', { level: 1, name: h }).first()).toBeVisible({ timeout: 60_000 });
  await page.waitForTimeout(900);
}
const shot = (page: Page, name: string) => page.screenshot({ path: `${dir}/${name}.png` });

test('phase 4 pages (dark)', async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto('/login');
  await page.evaluate(() => localStorage.setItem('tp_theme', 'dark'));
  await page.reload();
  await expect(page.getByRole('button', { name: 'Sign in with SSO' })).toBeVisible();
  await page.waitForTimeout(600);
  await shot(page, '20-login-sso');

  await login(page, /Platform admin/);
  await go(page, '/admin/users', /Users/);
  await shot(page, '21-admin-users');
  await page.getByRole('tab', { name: 'SCIM tokens' }).click();
  await page.waitForTimeout(400);
  await shot(page, '22-admin-scim');
  await go(page, '/admin/notifications', /Notifications/);
  await shot(page, '23-admin-notifications');
  await go(page, '/admin/compliance', /compliance/);
  await page.getByRole('button', { name: 'Verify hash chain' }).click();
  await expect(page.getByText(/Chain intact through/)).toBeVisible();
  await shot(page, '24-admin-audit-sink');
  await page.getByRole('tab', { name: 'Retention' }).click();
  await page.waitForTimeout(400);
  await shot(page, '25-admin-retention');
  await page.getByRole('tab', { name: 'Data export' }).click();
  await page.getByRole('button', { name: 'Start full export' }).click();
  await expect(page.getByText(/Manifest sha256/)).toBeVisible({ timeout: 20_000 });
  await page.waitForTimeout(4500); // toasts clear
  await shot(page, '26-admin-data-export');
  await page.getByRole('tab', { name: 'Usage metering' }).click();
  await page.waitForTimeout(500);
  await shot(page, '27-admin-metering');

  await go(page, '/integrations', /Integrations/);
  await page.getByRole('button', { name: 'Add connector' }).click();
  const w = page.getByRole('dialog', { name: 'Add a connector' });
  await w.getByRole('radio', { name: /Wazuh/ }).click();
  await w.getByRole('button', { name: 'Next' }).click();
  await page.waitForTimeout(400);
  await shot(page, '28-connector-wizard-manifest');
  await w.getByRole('checkbox', { name: /I have reviewed/ }).check();
  await w.getByRole('button', { name: 'Next' }).click();
  await w.getByLabel('Name', { exact: true }).fill('Wazuh · production');
  await w.getByLabel('Wazuh indexer URL').fill('https://wazuh.acme.internal:55000');
  await w.getByLabel('Indexer credentials').fill('screenshot-secret');
  await w.getByRole('button', { name: 'Create and test' }).click();
  await expect(w.getByText('Connection test passed')).toBeVisible();
  await w.getByRole('button', { name: /Backfill history/ }).click();
  await w.getByRole('button', { name: 'Start backfill' }).click();
  await expect(w.getByRole('progressbar', { name: 'Backfill progress' })).toBeVisible();
  await page.waitForTimeout(1500);
  await shot(page, '29-connector-backfill');
  await page.keyboard.press('Escape');

  await go(page, '/rules', /Detection rules/);
  await shot(page, '30-detection-rules');
  await page.getByRole('button', { name: /Encoded PowerShell|powershell/i }).first().click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.waitForTimeout(500);
  await shot(page, '31-detection-rule-detail');
  await page.keyboard.press('Escape');
});

test('customer portal (dark)', async ({ page }) => {
  await login(page, /Customer \(portal\)/);
  await expect(page).toHaveURL(/\/portal$/);
  await page.waitForTimeout(900);
  await shot(page, '32-portal-overview');
  await go(page, '/portal/cases', /Cases/);
  await page.getByRole('table', { name: 'Cases' }).getByRole('link').first().click();
  await expect(page.getByRole('heading', { name: 'Updates' })).toBeVisible();
  await page.waitForTimeout(700);
  await shot(page, '33-portal-case');
});

const LIGHT: [string, RegExp, string][] = [
  ['/', /Overview/, 'overview'],
  ['/alerts', /Alert/, 'alerts'],
  ['/alerts/al_chain_3', /./, 'alert-detail'],
  ['/incidents', /Incidents/, 'incidents'],
  ['/pages', /Pages/, 'pages'],
  ['/review', /review/i, 'review-queue'],
  ['/investigations', /Investigations/, 'investigations'],
  ['/graph', /graph/i, 'entity-graph'],
  ['/cases', /Cases/, 'cases'],
  ['/hunting', /Hunt/, 'hunting'],
  ['/intel', /intelligence/i, 'intel'],
  ['/reports', /SOC reporting/, 'reports'],
  ['/automation', /Approval/, 'approvals'],
  ['/decoys', /Decoys/, 'decoys'],
  ['/identities', /identities/i, 'agent-identities'],
  ['/rules', /Detection rules/, 'detection-rules'],
  ['/integrations', /Integrations/, 'integrations'],
  ['/admin/audit', /Audit/, 'audit'],
  ['/admin/users', /Users/, 'admin-users'],
  ['/admin/notifications', /Notifications/, 'admin-notifications'],
  ['/admin/compliance', /compliance/, 'admin-compliance'],
  ['/admin/ai', /AI/, 'ai-models'],
  ['/admin/agent-safety', /safety/i, 'agent-safety'],
];

test('light theme pass over every main page', async ({ page }) => {
  test.setTimeout(420_000);
  await page.addInitScript(() => localStorage.setItem('tp_theme', 'light'));
  await page.goto('/login');
  await page.waitForTimeout(600);
  await shot(page, 'light/00-login');
  await login(page, /Platform admin/, 'light');
  for (const [i, [p, h, name]] of LIGHT.entries()) {
    await go(page, p, h);
    await shot(page, `light/${String(i + 1).padStart(2, '0')}-${name}`);
  }
});

test('light theme customer portal', async ({ page }) => {
  await login(page, /Customer \(portal\)/, 'light');
  await page.waitForTimeout(900);
  await shot(page, 'light/30-portal-overview');
  await go(page, '/portal/incidents', /Incidents/);
  await shot(page, 'light/31-portal-incidents');
  await go(page, '/portal/reports', /Reports/);
  await shot(page, 'light/32-portal-reports');
});

test('gap-closure screens (dark)', async ({ page }) => {
  test.setTimeout(240_000);
  await login(page, /Platform admin/);
  await go(page, '/admin/ingestion', /Ingestion/);
  await shot(page, '34-dead-letters');
  await page.getByRole('table', { name: 'Dead letters' }).getByRole('row').nth(1).getByRole('button', { name: /^Inspect / }).click();
  await expect(page.getByTestId('dead-letter-payload')).toBeVisible();
  await page.waitForTimeout(400);
  await shot(page, '35-dead-letter-detail');
  await page.keyboard.press('Escape');
  await go(page, '/cases', /Cases/);
  await page.getByRole('table').getByRole('link').first().click();
  await expect(page.locator('#tasks')).toBeVisible();
  await page.locator('#tasks').getByRole('button', { name: 'Task' }).click();
  const dlg = page.getByRole('dialog', { name: 'New task' });
  await dlg.getByLabel('Title').fill('Collect the EDR triage package');
  await dlg.getByLabel('Due (optional)').fill('2030-01-01T09:30');
  await dlg.getByRole('button', { name: 'Create task' }).click();
  await page.waitForTimeout(4800);
  await page.locator('#tasks').scrollIntoViewIfNeeded();
  await shot(page, '36-case-tasks-tickets');
  await go(page, '/integrations', /Integrations/);
  await page.getByRole('table', { name: 'Ticket deliveries' }).scrollIntoViewIfNeeded();
  await page.waitForTimeout(500);
  await shot(page, '37-ticket-deliveries');
});

