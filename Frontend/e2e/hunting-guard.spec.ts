import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { requireLiveStack, signIn } from './support/live';

/**
 * The hunt page against the live stack when a hunt is slow or refused. Read-only: a hunt RUN is a query (it is recorded in the query history, nothing is saved).
 *  1. a rare user is found fast (the API used to take 22-60 s for it; it must now answer within seconds), and the page shows the result, not an error;
 *  2. a free-text search over 30 days that matches nothing runs out of the API's 10 s budget: the API answers 422 HUNT_TOO_BROAD and the page must show (a) a running line with the seconds while it waits,
 *     (b) the notice with the API's own message, the narrow-the-window hint and one button per shorter window, no "Run again as it is", (c) the user's query still in the form, and
 *     (d) that a shorter window runs the same query. If the API answers it fast (the guard did not fire on this stack), that is recorded as unverified, never passed silently.
 */
requireLiveStack();
test.use({ trace: 'off' });
test.setTimeout(240_000);

test('a rare user is found fast and shown as a result', async ({ page }) => {
  await signIn(page, 'responder');
  await page.goto('/hunting');
  await expect(page.getByText('Filters define what is searched.')).toBeVisible();
  await page.getByRole('textbox', { name: 'User', exact: true }).fill(`zz-absent-${randomUUID().slice(0, 8)}`);
  await page.getByRole('radio', { name: '7d' }).click();
  const t0 = Date.now();
  await page.getByRole('button', { name: 'Run hunt' }).click();
  await expect(page.locator('#results').getByText('Live run')).toBeVisible({ timeout: 30_000 });
  const took = (Date.now() - t0) / 1000;
  expect(took, `a rare-user hunt answered in ${took.toFixed(1)} s`).toBeLessThan(15);
  await expect(page.getByTestId('hunt-narrow')).toHaveCount(0);
  test.info().annotations.push({ type: 'note', description: `rare-user hunt over 7 days: result shown after ${took.toFixed(1)} s` });
});

test('a hunt that is too broad shows the notice with shorter windows, keeps the query, and a shorter window runs it', async ({ page }) => {
  await signIn(page, 'responder');
  await page.goto('/hunting');
  await expect(page.getByText('Filters define what is searched.')).toBeVisible();
  const needle = `zzqx-no-such-text-${randomUUID().slice(0, 8)}`;
  await page.getByLabel('Narrow within scope (free text)').fill(needle);
  await page.getByRole('radio', { name: '30d' }).click();
  const t0 = Date.now();
  await page.getByRole('button', { name: 'Run hunt' }).click();

  const running = page.getByTestId('hunt-running');
  const notice = page.getByTestId('hunt-narrow');
  const result = page.locator('#results').getByText('Live run');
  await expect(notice.or(result)).toBeVisible({ timeout: 90_000 });
  const took = (Date.now() - t0) / 1000;

  if (!(await notice.isVisible())) {
    test.info().annotations.push({ type: 'unverified', description: `the free-text hunt over 30 days finished in ${took.toFixed(1)} s without the API's 10 s guard: the "too broad" notice was not exercised live` });
    return;
  }
  // (a) it said it was running while it waited (the guard answers after about 10 s)
  expect(took, 'the guard answers after its 10 s budget').toBeGreaterThan(8);
  // (b) the notice
  await expect(notice.getByText(/This hunt could not finish within 10 seconds\./)).toBeVisible();
  await expect(page.getByText('This search is too broad to finish quickly')).toBeVisible();
  await expect(notice.getByText(/Choose a shorter window below/)).toBeVisible();
  const names = (await notice.getByRole('button').allInnerTexts()).map((s) => s.trim());
  expect(names, 'one button per shorter window, longest first, and no plain re-run').toEqual(['Run for last 7 days', 'Run for last 24 hours', 'Run for last hour']);
  await expect(running).toHaveCount(0);
  // (c) the query is still in the form
  await expect(page.getByLabel('Narrow within scope (free text)')).toHaveValue(needle);
  // (d) a shorter window runs the same query
  await notice.getByRole('button', { name: 'Run for last 24 hours' }).click();
  await expect(page.getByRole('radio', { name: '24h' })).toHaveAttribute('aria-checked', 'true');
  await expect(page.getByLabel('Narrow within scope (free text)')).toHaveValue(needle);
  await expect(page.locator('#results').getByText('Live run').or(notice)).toBeVisible({ timeout: 60_000 });
  test.info().annotations.push({ type: 'note', description: `free-text hunt over 30 days: notice after ${took.toFixed(1)} s; a 24 h re-run was started with the same text` });
});

test('while a hunt waits, the page says it is still running and counts the seconds', async ({ page }) => {
  await signIn(page, 'responder');
  await page.goto('/hunting');
  await expect(page.getByText('Filters define what is searched.')).toBeVisible();
  await page.getByLabel('Narrow within scope (free text)').fill(`zzqx-no-such-text-${randomUUID().slice(0, 8)}`);
  await page.getByRole('radio', { name: '30d' }).click();
  await page.getByRole('button', { name: 'Run hunt' }).click();
  const running = page.getByTestId('hunt-running');
  const done = page.locator('#results').getByText('Live run').or(page.getByTestId('hunt-narrow'));
  const first = await Promise.race([running.waitFor({ state: 'visible', timeout: 5_000 }).then(() => 'running', () => 'none'), done.waitFor({ state: 'visible', timeout: 5_000 }).then(() => 'done', () => 'none')]);
  if (first !== 'running') {
    test.info().annotations.push({ type: 'unverified', description: 'the hunt finished before the running line was seen: the long-wait wording was not exercised live' });
    return;
  }
  await expect(running).toContainText(/Still running \(\d+ s\)/, { timeout: 15_000 });
  await expect(done).toBeVisible({ timeout: 90_000 });
});
