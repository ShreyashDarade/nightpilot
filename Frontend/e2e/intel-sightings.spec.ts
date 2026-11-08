import { expect, test } from '@playwright/test';
import { as, requireLiveStack, signIn } from './support/live';

/**
 * The sightings of an indicator when the API stopped at its window (sightings_truncated). Live: looks up INTEL_INDICATOR (default workstation5, which has more than 5,000 sightings on tnt_scan_a, so the capped state is exercised; hr001 has 1,305)
 * through the console. When the API says the answer was cut off, the page must say "N+ events" and put the "Oldest of the most recent ..." note under First sighted; it must never show the window size as exact.
 * When the API does NOT say it was cut off, the spec does not look for another value: it records what the page showed as an unverified note (the truncated state was then not exercised live).
 * E2E_EXPECT_INTEL_WINDOW=1 makes a response WITHOUT the sightings_truncated field a failure; truncated=false is still not one (the count is recorded in the note).
 */
requireLiveStack();
test.use({ trace: 'off' });

const INDICATOR = process.env.INTEL_INDICATOR ?? 'workstation5';

test(`sightings of ${INDICATOR}: a cut-off answer reads "N+ events" with the window note`, async ({ page }) => {
  await signIn(page, 'analyst');
  const api = await (await as(page, 'analyst')).get<{ sightings_event_count: number; sightings_truncated?: boolean }>(`/v1/intel/lookup?indicator=${encodeURIComponent(INDICATOR)}`);
  expect(api.status, `the lookup answered ${api.status}`).toBe(200);
  // E2E_EXPECT_INTEL_WINDOW=1 (the smoke run on an API that ships the bounded sightings window): the answer MUST carry sightings_truncated. A missing field is a failure; false is not (the count is then recorded).
  if (process.env.E2E_EXPECT_INTEL_WINDOW === '1') {
    expect(typeof api.data?.sightings_truncated, `the API must send sightings_truncated as a boolean (it sent ${JSON.stringify(api.data?.sightings_truncated)}; count ${api.data?.sightings_event_count})`).toBe('boolean');
  }

  await page.goto('/intel');
  await expect(page.getByRole('heading', { level: 1, name: /intelligence/i })).toBeVisible();
  await page.getByLabel('Indicator').fill(INDICATOR);
  await page.getByRole('button', { name: 'Look up' }).click();
  const panel = page.locator('#lookup-result');
  const stat = panel.locator('dt', { hasText: 'Sightings in this tenant' }).locator('xpath=..');
  await expect(stat).toBeVisible({ timeout: 60_000 });
  const shown = ((await stat.locator('dd').innerText()) ?? '').trim();

  if (api.data?.sightings_truncated === true) {
    expect(shown, 'a cut-off answer is shown with a plus sign').toMatch(/^[\d,]+\+ events$/);
    await expect(panel.getByText(/^Oldest of the most recent [\d,]+ events$/)).toBeVisible();
    await expect(panel.getByText(/^From the most recent [\d,]+ events$/)).toBeVisible();
  } else {
    expect(shown, 'an exact answer carries no plus sign').not.toContain('+');
    test.info().annotations.push({ type: 'unverified', description: `${INDICATOR}: the API did not report sightings_truncated (count ${api.data?.sightings_event_count}, truncated ${String(api.data?.sightings_truncated)}); the page showed "${shown}". The truncated state was not exercised live.` });
  }
});
