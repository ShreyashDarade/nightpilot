import { expect, test } from '@playwright/test';
import { api, goTo, requireLiveStack, signIn } from './support/live';

/**
 * The acknowledgement note on the Pages inbox against the LIVE stack. READ ONLY: it never acknowledges a page (a page is a real on-call
 * event, and acknowledging one is somebody's decision). It checks what the API really returns and that the console shows exactly that:
 *  - an acknowledged page that carries an ack_note shows "Note: <text>" (data-testid="ack-note"); one without a note shows no note line;
 *  - a page that is not acknowledged offers the optional "Note (optional)" field to a role allowed to acknowledge.
 * When the stack holds no acknowledged page with a note, that part is recorded `unverified` with the reason.
 */
requireLiveStack();
test.setTimeout(180_000);
test.use({ trace: 'off' });

const unverified = (description: string) => test.info().annotations.push({ type: 'unverified', description });

interface PageRow { id: string; acked_by?: string | null; ack_note?: string | null }

test('pages inbox: the ack note the API returns is shown on its acknowledged page; open pages offer the optional note field', async ({ page }) => {
  await signIn(page, 'responder');
  const r = await api<PageRow[]>(page, 'GET', '/v1/pages');
  expect(r.status, JSON.stringify(r.error)).toBe(200);
  const rows = r.data ?? [];
  await goTo(page, '/pages', /Pages/);

  const withNote = rows.find((p) => p.acked_by && p.ack_note);
  const ackedNoNote = rows.find((p) => p.acked_by && !p.ack_note);
  const open = rows.find((p) => !p.acked_by);

  if (withNote) {
    const item = page.locator('li').filter({ hasText: withNote.id }).first();
    await expect(item.getByTestId('ack-note')).toHaveText(`Note: ${withNote.ack_note}`);
  } else {
    unverified('no acknowledged page on this stack carries an ack_note, and this spec never acknowledges a real page, so the note display is covered by unit tests only');
  }
  if (ackedNoNote) {
    const item = page.locator('li').filter({ hasText: ackedNoNote.id }).first();
    await expect(item).toContainText('Acknowledged by');
    await expect(item.getByTestId('ack-note')).toHaveCount(0);
  }
  if (open) {
    const item = page.locator('li').filter({ hasText: open.id }).first();
    await expect(item.getByPlaceholder('Note (optional)')).toBeVisible();
  } else {
    unverified('no open page on this stack, so the optional note field on an unacknowledged page was not looked at');
  }
  if (rows.length === 0) unverified('the stack has no pages at all');
});
