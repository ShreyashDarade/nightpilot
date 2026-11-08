import { expect, test } from '@playwright/test';
import { as, goTo, requireLiveStack, signIn } from './support/live';

/**
 * The header of a report made by a schedule: the schedule id is one long unbroken string, and at 1280 px it used to run over the "Narrated by" column.
 * Live: opens a real scheduled report (the API says which) at 1280 px and measures that no header cell's text spills out of its cell or onto its neighbour.
 */
requireLiveStack();
test.use({ viewport: { width: 1280, height: 800 } });

test('a scheduled report header keeps the schedule id inside its cell at 1280 px', async ({ page }) => {
  await signIn(page, 'manager');
  const list = (await (await as(page, 'manager')).get<{ id: string; schedule_id?: string | null; status: string }[] | { items: { id: string; schedule_id?: string | null; status: string }[] }>('/v1/reports')).data;
  const rows = Array.isArray(list) ? list : (list?.items ?? []);
  const rep = rows.find((r) => r.schedule_id && r.status === 'ready');
  test.skip(!rep, 'no finished report made by a schedule on this tenant');
  await goTo(page, `/reports/${rep!.id}`);
  const id = page.getByTestId('report-schedule-id');
  await expect(id).toBeVisible({ timeout: 30_000 });
  const cell = id.locator('xpath=ancestor::div[./dt][1]');
  const idBox = (await id.boundingBox())!;
  const cellBox = (await cell.boundingBox())!;
  expect(idBox.x + idBox.width, 'the schedule id stays inside its header cell').toBeLessThanOrEqual(cellBox.x + cellBox.width + 1);
  const next = page.locator('dt', { hasText: 'Narrated by' }).locator('xpath=..');
  const nextBox = (await next.boundingBox())!;
  const overlaps = idBox.x < nextBox.x + nextBox.width && idBox.x + idBox.width > nextBox.x && idBox.y < nextBox.y + nextBox.height && idBox.y + idBox.height > nextBox.y;
  expect(overlaps, 'the schedule id does not overlap the "Narrated by" cell').toBe(false);
});
