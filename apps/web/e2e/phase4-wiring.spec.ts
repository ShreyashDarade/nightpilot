import { expect, test, type Page } from '@playwright/test';

/** Phase 4 follow-ups against the mock API: newly wired backend routes and the AI safety controls. */
async function login(page: Page, label: RegExp) {
  await page.goto('/login');
  await page.getByRole('button', { name: label }).first().click({ timeout: 60_000 });
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page).not.toHaveURL(/\/login/, { timeout: 60_000 });
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible({ timeout: 60_000 });
}
async function nav(page: Page, name: string, heading: string) {
  await page.getByRole('complementary', { name: 'Primary' }).getByRole('link', { name }).click();
  await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible({ timeout: 60_000 });
}
async function reauth(page: Page) {
  const r = page.getByRole('dialog', { name: 'Confirm your password' });
  await r.getByRole('textbox', { name: 'Password' }).fill('demo1234');
  await r.getByRole('button', { name: 'Confirm' }).click();
}

test.describe('wired backend routes', () => {
  test('connector details: poll now, job history, settings with poll interval, write-only credential rotation', async ({ page }) => {
    const NEW = 'rotated-credential-e2e-5150';
    await login(page, /Platform admin/);
    await nav(page, 'Integrations', 'Integrations');
    await page.getByRole('button', { name: 'Add connector' }).click();
    const w = page.getByRole('dialog', { name: 'Add a connector' });
    await w.getByRole('radio', { name: /Wazuh/ }).click();
    await w.getByRole('button', { name: 'Next' }).click();
    await w.getByRole('checkbox', { name: /I have reviewed/ }).check();
    await w.getByRole('button', { name: 'Next' }).click();
    await w.getByLabel('Name', { exact: true }).fill('Wazuh jobs');
    await w.getByLabel('Wazuh indexer URL').fill('https://wazuh.acme.test:55000');
    await w.getByLabel('Indexer credentials').fill('triagepilot:first-secret-1');
    await w.getByRole('button', { name: 'Create and test' }).click();
    await expect(w.getByText('Connection test passed')).toBeVisible();
    await w.getByRole('button', { name: /Backfill history/ }).click();
    await w.getByRole('button', { name: 'Start backfill' }).click();
    await expect(w.getByText('Backfill complete')).toBeVisible({ timeout: 20_000 });
    await w.getByRole('button', { name: 'Done' }).click();

    await page.getByRole('button', { name: 'Details for Wazuh jobs' }).click();
    const d = page.getByRole('dialog', { name: 'Wazuh jobs' });
    await expect(d.getByRole('table', { name: 'Connector jobs' }).getByText('Succeeded')).toBeVisible();
    await d.getByRole('button', { name: 'Poll now' }).click();
    await expect(page.getByText('Poll queued')).toBeVisible();

    await d.getByRole('tab', { name: 'Settings' }).click();
    await d.getByLabel('Poll interval (seconds)').fill('5');
    await expect(d.getByText('At least 15.')).toBeVisible();
    await d.getByLabel('Poll interval (seconds)').fill('120');
    await d.getByRole('button', { name: 'Save changes' }).click();
    await expect(page.getByText('Connector updated')).toBeVisible();

    await d.getByRole('tab', { name: 'Rotate credential' }).click();
    const field = d.getByLabel('New credential');
    await expect(field).toHaveAttribute('type', 'password');
    await field.fill(NEW);
    await d.getByRole('button', { name: 'Rotate credential' }).click();
    await reauth(page);
    await expect(page.getByText('Credential rotated')).toBeVisible();
    await expect(page.locator('input[name^="tp-rotate-"]')).toHaveValue('');
    expect(await page.content()).not.toContain(NEW);
  });

  test('raw payload: untrusted monospace text with hash and received time, never rendered as HTML', async ({ page }) => {
    await login(page, /Responder L2/);
    await page.goto('/alerts/al_chain_3');
    await page.getByRole('button', { name: /Fields & integrity/ }).first().click();
    await page.getByRole('button', { name: 'View raw payload' }).first().click();
    const raw = page.getByRole('region', { name: 'Raw payload (untrusted content)' }).first();
    await expect(raw.getByText('Untrusted content', { exact: true })).toBeVisible();
    await expect(raw.getByTestId('raw-sha256')).not.toBeEmpty();
    await expect(raw.getByTestId('raw-payload')).toContainText('<img src=x onerror=');
    await expect(raw.locator('img')).toHaveCount(0);
    await expect(raw.getByRole('button', { name: 'Copy' })).toBeVisible();
  });

  test('a failed notification delivery can be retried', async ({ page }) => {
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Notifications', 'Notifications');
    await page.getByRole('button', { name: 'Retry delivery dl_3' }).click();
    await expect(page.getByText('Delivered on retry')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Retry delivery dl_3' })).toHaveCount(0);
  });

  test('audit sink changes need re-authentication; verify reports what was checked', async ({ page }) => {
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Compliance', 'Data & compliance');
    await page.getByRole('button', { name: 'Save destination' }).click();
    await reauth(page);
    await expect(page.getByText('Audit sink saved')).toBeVisible();
    await page.getByRole('button', { name: 'Verify hash chain' }).click();
    await expect(page.getByText(/events checked/)).toBeVisible();
  });
});

test.describe('AI safety controls', () => {
  test('turning pseudonymization off needs a confirmation and reauth, and shows the backend warning', async ({ page }) => {
    await login(page, /Platform admin/);
    await page.goto('/admin/ai');
    await expect(page.getByText(/AI verdicts are advisory/).first()).toBeVisible({ timeout: 60_000 });
    await page.getByRole('switch', { name: 'Pseudonymize entities' }).click();
    const confirm = page.getByRole('dialog', { name: 'Send raw entity values to hosted models?' });
    await expect(confirm).toContainText('real hostnames, user names, IP addresses');
    await confirm.getByRole('button', { name: 'Turn off pseudonymization' }).click();
    await expect(page.getByText('Off: raw entity values reach the provider.')).toBeVisible();
    await page.getByRole('button', { name: 'Save settings' }).click();
    await reauth(page);
    await expect(page.getByText('AI settings saved')).toBeVisible();
    await expect(page.getByText(/pseudonymization is off: raw entity values/)).toBeVisible();
  });

  test('AI verdicts read as suggestions with Accept / Amend / Reject always visible', async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('tp_mock_speed', '0.2'));
    await login(page, /Analyst L1/);
    await page.goto('/alerts/al_chain_3');
    await page.getByRole('button', { name: /Start AI investigation/ }).click();
    await expect(page.getByRole('region', { name: 'Investigation execution graph' })).toBeVisible({ timeout: 30_000 });
    const findings = page.locator('#findings');
    await expect(findings.getByText('AI verdicts are advisory — an analyst disposition is required.')).toBeVisible({ timeout: 60_000 });
    await expect(findings.getByText(/AI suggests/)).toBeVisible();
    const disp = findings.getByRole('group', { name: 'Analyst disposition' });
    for (const n of ['Accept', 'Amend', 'Reject']) await expect(disp.getByRole('button', { name: n })).toBeVisible();
    await disp.getByRole('button', { name: 'Amend' }).click();
    await disp.getByLabel('Your verdict').selectOption({ index: 0 });
    await disp.getByRole('button', { name: 'Record amended verdict' }).click();
    await expect(page.getByText('Disposition recorded: amended')).toBeVisible();
    await expect(disp.getByText(/Recorded:/)).toBeVisible();
    // nothing AI-derived offers to close, suppress or de-escalate
    await expect(findings.getByRole('button', { name: /close|suppress|de-escalate/i })).toHaveCount(0);
  });

  test('scoring policy: default risk-policy-1.4a and an opt-in candidate rule pack (admin)', async ({ page }) => {
    await login(page, /Platform admin/);
    await page.goto('/admin/ai');
    const panel = page.locator('#ai-scoring');
    await expect(panel.getByText('risk-policy-1.4a').first()).toBeVisible({ timeout: 60_000 });
    await expect(panel.getByText('not yet validated on held-out data')).toBeVisible();
    await panel.getByRole('switch', { name: 'Rule pack candidate-critical-rules-2026-10' }).click();
    await expect(page.getByText('Rule pack candidate-critical-rules-2026-10 enabled')).toBeVisible();
    await expect(panel.getByText('risk-policy-1.4a+candidate-critical-rules-2026-10')).toBeVisible();
  });
});

test.describe('backend item 12', () => {
  test('retention: Run now, run history with per-class results, retry a partial run', async ({ page }) => {
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Compliance', 'Data & compliance');
    await page.getByRole('tab', { name: 'Retention' }).click();
    await page.getByRole('button', { name: 'Run now' }).click();
    await expect(page.getByText('Retention run queued')).toBeVisible();
    const runs = page.getByRole('table', { name: 'Retention runs' });
    await expect(runs.getByText('Partial')).toBeVisible({ timeout: 20_000 });
    await expect(runs.getByRole('listitem').filter({ hasText: /Model traces: error \(Storage timeout\)/ })).toBeVisible();
    await runs.getByRole('button', { name: /^Retry retention run / }).click();
    await expect(page.getByText('Retry queued')).toBeVisible();
    await expect(runs.getByText('Succeeded')).toBeVisible({ timeout: 20_000 });
    await expect(runs.getByText(/retry of rr_/)).toBeVisible();
  });

  test('a finished data export downloads as a zip', async ({ page }) => {
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Compliance', 'Data & compliance');
    await page.getByRole('tab', { name: 'Data export' }).click();
    await page.getByRole('button', { name: 'Start full export' }).click();
    const btn = page.getByRole('button', { name: /^Download export / });
    await expect(btn).toBeVisible({ timeout: 20_000 });
    const req = page.waitForRequest((r) => /\/v1\/admin\/exports\/[^/]+\/download$/.test(r.url()));
    const dl = page.waitForEvent('download');
    await btn.click();
    await req;
    expect((await dl).suggestedFilename()).toMatch(/^triagepilot-export-.*\.zip$/);
  });

  test('portal settings: an admin turns customer comments off and the customer sees why', async ({ page }) => {
    await login(page, /Platform admin/);
    await nav(page, 'Administration · Users', 'Users & access');
    await page.getByRole('tab', { name: 'Customer portal' }).click();
    const sw = page.getByRole('switch', { name: /Customers may comment on their cases/ });
    await expect(sw).toHaveAttribute('aria-checked', 'true');
    await sw.click();
    await expect(page.getByText('Portal comments turned off')).toBeVisible();
    await expect(sw).toHaveAttribute('aria-checked', 'false');

    // same browser (mock state is in memory): sign in as the customer without reloading
    await page.getByRole('button', { name: /^Account menu for/ }).click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.getByRole('button', { name: /Customer \(portal\)/ }).first().click();
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page).toHaveURL(/\/portal$/, { timeout: 60_000 });
    await page.getByRole('navigation', { name: 'Portal' }).getByRole('link', { name: 'Cases' }).click();
    await page.getByRole('table', { name: 'Cases' }).getByRole('link').first().click();
    await page.getByLabel('Add a comment for your SOC team').fill('Is this host ours?');
    await page.getByRole('button', { name: 'Send comment' }).click();
    await expect(page.getByText('Comments are turned off', { exact: true })).toBeVisible();
    await expect(page.getByText('Comments from the portal are turned off for your organisation.')).toBeVisible();
    await expect(page.getByLabel('Add a comment for your SOC team')).toHaveCount(0);
  });
});

