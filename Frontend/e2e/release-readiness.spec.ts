import { expect, test } from '@playwright/test';
import { api, as, goTo, requireLiveStack, signIn } from './support/live';

/**
 * Release readiness against the LIVE stack: the admin view is built only from answers the API already gives, so each row is checked against the API's own answer. Nothing is assumed about
 * what the stack reports: the row for a source must say "Ready" only when that source's own answer is fine, and "Unknown" when the source did not report.
 */
requireLiveStack();
test.use({ trace: 'off' });

interface Health { api: string; db: string; queue: string; search: string; model_gateway: { degraded: boolean }; kill_switch?: { engaged: boolean } }
interface Summary { categories: { detectors_total: number; detectors_enabled: number; proof: { not_yet_proven: number } }[] }

test('release readiness: every row follows the API\'s own answer, unreported things are unknown, the gaps are listed, and an analyst is refused', async ({ page }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  const health = await admin.get<Health>('/v1/system/health');
  const summary = await admin.get<Summary>('/v1/protection/summary');
  expect(health.status, JSON.stringify(health.error)).toBe(200);
  expect(summary.status, JSON.stringify(summary.error)).toBe(200);

  await goTo(page, '/admin/release-readiness', /Release readiness/);
  const rows = page.getByRole('list', { name: 'Readiness checks' }).locator('li');
  await expect(rows.first()).toBeVisible({ timeout: 60_000 });
  expect(await rows.count()).toBeGreaterThanOrEqual(8);

  // platform services: Ready only when every service the API names is ok and the model gateway is not degraded
  const h = health.data!;
  const healthy = [h.api, h.db, h.queue, h.search].every((v) => v === 'ok') && !h.model_gateway.degraded;
  await expect(page.locator('li[data-readiness-id="platform"]')).toHaveAttribute('data-status', healthy ? 'ready' : 'attention');
  // the kill switch row follows the API's field, and a missing field is unknown
  await expect(page.locator('li[data-readiness-id="kill_switch"]')).toHaveAttribute('data-status', h.kill_switch === undefined ? 'unknown' : h.kill_switch.engaged ? 'attention' : 'ready');
  // detectors: attention when any detector is off or not yet proven, from the API's own counts
  const total = summary.data!.categories.reduce((n, c) => n + c.detectors_total, 0);
  const enabled = summary.data!.categories.reduce((n, c) => n + c.detectors_enabled, 0);
  const notYet = summary.data!.categories.reduce((n, c) => n + c.proof.not_yet_proven, 0);
  await expect(page.locator('li[data-readiness-id="detector_proof"]')).toHaveAttribute('data-status', total === 0 ? 'unknown' : enabled < total || notYet > 0 ? 'attention' : 'ready');
  // multi-factor sign-in is the identity provider's: never "ready"
  await expect(page.locator('li[data-readiness-id="mfa"]')).toHaveAttribute('data-status', 'unknown');

  // the summary line counts what the rows say, and never says "ready" for everything while something is unknown
  const statuses = await rows.evaluateAll((els) => els.map((e) => e.getAttribute('data-status')));
  const line = (await page.getByTestId('readiness-summary-line').innerText()).trim();
  const ready = statuses.filter((s) => s === 'ready').length;
  const unknown = statuses.filter((s) => s === 'unknown').length;
  if (ready > 0) expect(line).toContain(`${ready} ready`);
  if (unknown > 0) expect(line).toContain(`${unknown} unknown`);

  // what no API reports is listed
  await expect(page.getByTestId('readiness-gaps')).toContainText('Restore drills');
  // the platform-status rows follow that API's own answer: a part with a reason is unknown, never ready
  const ps = await admin.get<Record<string, { reason?: string | null; days_remaining?: number | null; last_backup_at?: string | null }>>('/v1/admin/platform-status');
  if (ps.status === 200) {
    const tls = ps.data!.tls!;
    const expected = tls.reason ? 'unknown' : tls.days_remaining == null ? 'unknown' : tls.days_remaining < 14 ? 'attention' : 'ready';
    await expect(page.locator('li[data-readiness-id="tls"]')).toHaveAttribute('data-status', expected);
    // the base backup row follows the API: Ready once the platform reports a time, unknown until then (it was unknown before the first base backup)
    await expect(page.locator('li[data-readiness-id="walg_base_backup"]')).toHaveAttribute('data-status', ps.data!.walg_base_backup?.last_backup_at ? 'ready' : 'unknown');
  } else test.info().annotations.push({ type: 'unverified', description: `GET /v1/admin/platform-status answered ${ps.status}: the platform-status rows were not compared` });

  // an analyst may not open it
  await page.evaluate(() => localStorage.clear());
  await signIn(page, 'analyst');
  await goTo(page, '/admin/release-readiness', /Release readiness/);
  await expect(page.getByText('limited to administrators')).toBeVisible();
  expect((await api(page, 'GET', '/v1/admin/security-posture')).status).toBe(403);
});
