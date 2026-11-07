import { expect, test } from '@playwright/test';
import { ROLES, BACKEND_ROLE, accountEmail, api, myPermissions, requireLiveStack, signIn } from './support/live';

/**
 * Real sign-in against the live API. The console offers no demo accounts and ships no mock layer: the login page is a plain
 * email + password form (or SSO), and every role reaches its own home screen with a session the API recognises.
 */
requireLiveStack();

test('the login page is a plain password form: no demo accounts, no mock identity provider, no service worker', async ({ page }) => {
  await page.goto('/login');
  await expect(page.getByLabel('Email')).toBeVisible({ timeout: 60_000 });
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible();
  await expect(page.getByText('Demo accounts')).toHaveCount(0);
  await expect(page.getByText(/demo1234/)).toHaveCount(0);
  // the paths the removed mock layer used to serve must not answer with a mock page or a worker script
  const probe = await page.evaluate(async () => {
    const sw = await fetch('/mockServiceWorker.js');
    return { swType: sw.headers.get('content-type') ?? '', swHead: (await sw.text()).slice(0, 80), workers: (await navigator.serviceWorker?.getRegistrations?.().catch(() => []))?.length ?? 0 };
  });
  expect(probe.swType).not.toMatch(/javascript/);
  expect(probe.swHead).not.toMatch(/Mock Service Worker/);
  expect(probe.workers).toBe(0);
  await page.goto('/mock-idp/authorize');
  await expect(page.getByText(/mock identity provider/i)).toHaveCount(0);
});

test('a wrong password is refused by the API and the user stays on the login page', async ({ page }) => {
  await page.goto('/login');
  await page.getByLabel('Email').fill(accountEmail('analyst'));
  await page.getByLabel('Password').fill('not-the-password-' + Date.now());
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('alert')).toBeVisible({ timeout: 30_000 });
  await expect(page).toHaveURL(/\/login/);
  expect(await page.evaluate(() => localStorage.getItem('tp_token'))).toBeNull();
});

for (const role of ROLES) {
  test(`${role}: signs in with the real account and the API reports the matching role`, async ({ page }) => {
    await signIn(page, role);
    const me = await myPermissions(page);
    expect(me.role).toBe(BACKEND_ROLE[role]);
    expect(me.permissions.length).toBeGreaterThan(0);
    const path = new URL(page.url()).pathname;
    if (role === 'viewer') expect(path).toMatch(/^\/portal/);
    else expect(path).not.toMatch(/^\/(login|portal)/);
  });
}

test('signing out ends the session: the API refuses the old token and the console returns to login', async ({ page }) => {
  await signIn(page, 'analyst');
  const token = await page.evaluate(() => localStorage.getItem('tp_token'));
  expect(token).toBeTruthy();
  await page.keyboard.press('Control+K');
  await page.getByRole('option', { name: /Sign out/ }).click();
  await expect(page).toHaveURL(/\/login/, { timeout: 30_000 });
  expect(await page.evaluate(() => localStorage.getItem('tp_token'))).toBeNull();
  const after = await api(page, 'GET', '/v1/me', undefined, { Authorization: `Bearer ${token}` });
  expect([401, 403]).toContain(after.status);
});
