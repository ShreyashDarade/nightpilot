import { expect, test, type Page } from '@playwright/test';

async function login(page: Page, label: string) {
  await page.addInitScript(() => localStorage.setItem('tp_mock_speed', '0.2'));
  await page.goto('/login');
  await page.getByRole('button', { name: new RegExp(label) }).click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible({ timeout: 45_000 });
}

/**
 * Hold until the expected state appears, then release. HoldButton confirms on the first animation frame after
 * 1.2 s of wall-clock time; under load frames are delayed, so a fixed-length hold can release too early.
 */
async function holdUntil(page: Page, name: RegExp, done: ReturnType<Page['getByText']>, maxMs = 20_000) {
  const btn = page.getByRole('button', { name }).first();
  await expect(btn).toBeEnabled();
  await btn.scrollIntoViewIfNeeded();
  const box = await btn.boundingBox();
  if (!box) throw new Error('hold button not visible');
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  try {
    await expect(done).toBeVisible({ timeout: maxMs });
  } finally {
    await page.mouse.up();
  }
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
  await expect(page.getByText('You can’t approve your own request.').first()).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole('button', { name: /Hold to approve/ }).first()).toBeDisabled();
  await page.evaluate(() => localStorage.clear());

  await page.goto('/login');
  await page.getByRole('button', { name: /SOC Manager/ }).click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible({ timeout: 45_000 });
  await page.goto('/automation');
  await expect(page.getByRole('button', { name: /Hold to approve/ }).first()).toBeEnabled({ timeout: 30_000 });
  await hold(page, /Hold to approve/, 300); // too short: nothing happens
  await expect(page.getByText('Released before confirming. Nothing was changed.').first()).toBeVisible();
  await expect(page.getByText('Approved — ready to execute')).toHaveCount(0);
  const decided = page.waitForResponse((r) => r.url().includes('/approvals') && r.request().method() === 'POST', { timeout: 30_000 });
  await holdUntil(page, /Hold to approve/, page.getByText('Approved — ready to execute'));
  expect((await decided).status()).toBe(200);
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
  await holdUntil(page, /Hold to engage/, page.getByRole('textbox', { name: 'Password' }));
  await page.getByRole('textbox', { name: 'Password' }).fill('demo1234');
  await page.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByRole('region', { name: 'Kill switch engaged' })).toBeVisible();
  await page.goto('/alerts');
  await expect(page.getByRole('region', { name: 'Kill switch engaged' })).toBeVisible();
});
