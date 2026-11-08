import { expect, test } from '@playwright/test';
import { goTo, requireLiveStack, signIn } from './support/live';

/**
 * About and licences, against the LIVE stack: the licence notices are a static file next to the console (no API call), reachable from the account menu, showing MITRE's copyright
 * designation, and the ATT&CK tab carries the one-line MITRE notice that points at it. Needs the Caddy edge (a dev server serves the file too, from the repository root).
 */
requireLiveStack();
test.use({ trace: 'off' });

test('the notices file is served, the account menu opens it, MITRE\'s designation is shown, and the ATT&CK tab points at it', async ({ page }) => {
  await signIn(page, 'analyst');

  // the file itself: plain text starting with its title line (the edge must not answer the console's index.html for it)
  const raw = await page.evaluate(async () => {
    const r = await fetch('/THIRD_PARTY_NOTICES.txt', { cache: 'no-cache' });
    return { status: r.status, type: r.headers.get('content-type') ?? '', head: (await r.text()).slice(0, 60) };
  });
  expect(raw.status).toBe(200);
  expect(raw.type).toMatch(/text\/plain/);
  expect(raw.head).toContain('THIRD-PARTY NOTICES');

  // the licence texts of the JavaScript packages are served as text and start with their title line
  const lic = await page.evaluate(async () => {
    const r = await fetch('/THIRD_PARTY_LICENSES_JS.txt', { cache: 'no-cache' });
    return { status: r.status, type: r.headers.get('content-type') ?? '', head: (await r.text()).slice(0, 80) };
  });
  expect(lic.status).toBe(200);
  expect(lic.type).toMatch(/text\/plain/);
  expect(lic.head).toContain('LICENCE TEXTS');

  // from the account menu on a normal page
  await page.getByRole('button', { name: /^Account menu for/ }).click();
  await page.getByRole('menuitem', { name: 'About and licences' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'About and licences' })).toBeVisible();
  await expect(page.getByTestId('notices-unavailable')).toHaveCount(0);
  await expect(page.getByRole('navigation', { name: 'Sections of the notices' })).toBeVisible();
  const pointer = page.getByTestId('mitre-pointer');
  await expect(pointer).toContainText('MITRE ATT&CK');
  // MITRE's copyright designation is in the section the pointer names, as written in the file
  const section = page.locator('[data-testid^="notices-section-"]').filter({ hasText: 'The MITRE Corporation' }).first();
  await expect(section).toBeVisible();

  // the ATT&CK tab carries the one-line notice, and its link leads back here
  await goTo(page, '/intel?tab=techniques', /intelligence/i);
  const notice = page.getByTestId('attack-notice').first();
  await expect(notice).toContainText('The MITRE Corporation, used under its terms');
  await notice.getByRole('link', { name: 'About' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'About and licences' })).toBeVisible();
});
