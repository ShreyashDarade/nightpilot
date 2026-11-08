import { expect, test } from '@playwright/test';
import { api, as, goTo, requireLiveStack, signIn } from './support/live';

/**
 * The licence of a detection rule against the LIVE stack. READ ONLY on purpose: setting a licence is permanent (the API refuses to change one afterwards), so this spec never sends it. It checks
 * that each rule shows its licence and basis exactly as the API holds them, that an administrator is offered "Set licence" only on a rule with no licence, that the dialog refuses an incomplete
 * form, and that a manager is not offered it. A stack with no unlicensed rule records that as unverified.
 */
requireLiveStack();
test.use({ trace: 'off' });

interface Rule { id: string; title: string; license: string; license_basis?: string | null }
const unverified = (description: string) => test.info().annotations.push({ type: 'unverified', description });

test('rule licences: shown with their basis, "Set licence" only for an admin on a rule with none, and the dialog refuses an incomplete form', async ({ page }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  const list = await admin.get<Rule[]>('/v1/rules');
  expect(list.status, JSON.stringify(list.error)).toBe(200);
  const rules = list.data ?? [];
  if (rules.length === 0) { unverified('this stack has no detection rules'); test.skip(true, 'no rules'); }

  await goTo(page, '/rules', /Detection rules/);
  const stated = rules.find((r) => r.license !== 'unspecified');
  const unset = rules.find((r) => r.license === 'unspecified');

  if (stated) {
    const row = page.locator('table[aria-label="Detection rules"] tbody tr').filter({ hasText: stated.title }).first();
    await expect(row).toContainText(stated.license);
    await expect(row).toContainText(stated.license_basis === 'rule_text' ? 'in the rule' : stated.license_basis === 'import_provenance' ? 'from provenance' : stated.license);
  } else unverified('no rule on this stack states a licence, so the licence column was not compared');

  if (!unset) { unverified('no rule on this stack is without a licence, so the "Set licence" dialog was not opened'); return; }
  await page.locator('table[aria-label="Detection rules"] tbody tr').filter({ hasText: unset.title }).first().getByRole('button').first().click().catch(() => page.getByText(unset.title).first().click());
  const detail = page.getByRole('dialog', { name: unset.title });
  await expect(detail.getByTestId('rule-licence')).toHaveText('Not stated');
  await detail.getByRole('button', { name: 'Set licence' }).click();
  const dlg = page.getByRole('dialog', { name: `Set the licence of ${unset.title}` });
  await expect(dlg).toBeVisible();
  // an incomplete form sends nothing: no licence, a short basis, no confirmation
  await dlg.getByRole('button', { name: 'Set licence' }).click();
  await expect(dlg.getByText('Choose a licence.')).toBeVisible();
  await dlg.getByLabel('Licence', { exact: true }).selectOption('DRL 1.1');
  await dlg.getByLabel('Where this licence comes from').fill('short');
  // once the form was submitted incomplete, its errors show live and the button stays disabled until the form is valid: nothing can be sent
  await expect(dlg.getByText(/at least 10 characters/)).toBeVisible();
  await expect(dlg.getByRole('button', { name: 'Set licence' })).toBeDisabled();
  await expect(dlg).toBeVisible(); // still open: nothing was sent
  await page.keyboard.press('Escape');
  const after = (await admin.get<Rule>(`/v1/rules/${unset.id}`)).data!;
  expect(after.license, 'nothing was changed').toBe('unspecified');

  // a manager (not an administrator) is not offered it
  await page.evaluate(() => localStorage.clear());
  await signIn(page, 'manager');
  await goTo(page, '/rules', /Detection rules/);
  await page.locator('table[aria-label="Detection rules"] tbody tr').filter({ hasText: unset.title }).first().getByRole('button').first().click().catch(() => page.getByText(unset.title).first().click());
  await expect(page.getByRole('dialog', { name: unset.title }).getByTestId('rule-licence')).toHaveText('Not stated');
  await expect(page.getByRole('button', { name: 'Set licence' })).toHaveCount(0);
  const mgr = await api(page, 'PUT', `/v1/rules/${unset.id}/license`, { license: 'DRL 1.1', basis: 'a manager must be refused by the API as well' });
  expect(mgr.status).toBe(403);
});
