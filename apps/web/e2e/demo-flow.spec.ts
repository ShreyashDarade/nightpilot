import { expect, test, type Page } from '@playwright/test';

async function login(page: Page, label: string) {
  await page.addInitScript(() => localStorage.setItem('tp_mock_speed', '0.2'));
  await page.goto('/login');
  await page.getByRole('button', { name: new RegExp(label) }).click();
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

async function hold(page: Page, name: RegExp, ms: number) {
  const box = await page.getByRole('button', { name }).first().boundingBox();
  if (!box) throw new Error('hold button not visible');
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.waitForTimeout(ms);
  await page.mouse.up();
}

test('analyst triages an alert and an AI investigation streams to a verified, cited finding', async ({ page }) => {
  await login(page, 'Responder L2');
  await page.goto('/alerts/al_chain_3');
  await expect(page.getByText('Missing context:')).toBeVisible(); // missing input is explicit, not zero
  await page.getByRole('button', { name: /Start AI investigation/ }).click();
  await expect(page.getByRole('region', { name: 'Investigation execution graph' })).toBeVisible();
  await expect(page.getByText(/Verified/)).toBeVisible({ timeout: 40_000 });
  await expect(page.getByText('AI · generated').first()).toBeVisible();
  // hovering a citation chip highlights its evidence card
  await page.getByRole('button', { name: /^Evidence 1/ }).first().hover();
  await expect(page.locator('#findings')).toBeVisible();
});

test('separation of duties: proposer cannot approve, manager can with hold-to-approve', async ({ page }) => {
  await login(page, 'Responder L2');
  await page.goto('/automation');
  await expect(page.getByText('You can’t approve your own request.').first()).toBeVisible();
  await expect(page.getByRole('button', { name: /Hold to approve/ }).first()).toBeDisabled();
  await page.evaluate(() => localStorage.clear());

  await page.goto('/login');
  await page.getByRole('button', { name: /SOC Manager/ }).click();
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  await page.goto('/automation');
  await hold(page, /Hold to approve/, 300); // too short: nothing happens
  await expect(page.getByText('Approved — ready to execute')).toHaveCount(0);
  await hold(page, /Hold to approve/, 1600);
  await expect(page.getByText('Approved — ready to execute')).toBeVisible();
});

test('critical page is persistent and acknowledgeable; forced-critical rule is explained', async ({ page }) => {
  await login(page, 'SOC Manager');
  await expect(page.getByRole('region', { name: 'Active page' })).toContainText('PAGE');
  await page.goto('/incidents/inc_001');
  await expect(page.getByText(/Forced Critical by rule:/).first()).toBeVisible();
  await page.getByRole('button', { name: 'Acknowledge' }).click();
  await expect(page.getByRole('region', { name: 'Active page' })).toHaveCount(0);
});

test('kill switch needs a reason, a hold and a password, then shows across the app', async ({ page }) => {
  await login(page, 'Platform admin');
  await page.goto('/admin/agent-safety');
  await page.getByRole('button', { name: /Stop runs/ }).click();
  await expect(page.getByRole('button', { name: /Hold to engage/ })).toBeDisabled();
  await page.getByLabel('Reason (required)').fill('Worker attempted egress to a non-allowlisted host');
  await hold(page, /Hold to engage/, 2400);
  await page.getByRole('textbox', { name: 'Password' }).fill('demo1234');
  await page.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByRole('region', { name: 'Kill switch engaged' })).toBeVisible();
  await page.goto('/alerts');
  await expect(page.getByRole('region', { name: 'Kill switch engaged' })).toBeVisible();
});
