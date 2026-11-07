import { expect, test } from '@playwright/test';
import { api, as, confirmReauthIfAsked, goTo, requireLiveStack, signIn, signOut, skipIfMissing } from './support/live';

/**
 * "Notification rules" against the LIVE stack: a real admin creates a rule through the console, sends a test, reads the rule's
 * delivery log and deletes it behind the confirm dialog; the API is checked after each step. Nothing is faked or intercepted.
 * The rule sends to a notification channel that already exists on the stack (none is created or changed here).
 */
requireLiveStack();
test.setTimeout(240_000);
test.use({ trace: 'off' });

const unverified = (description: string) => test.info().annotations.push({ type: 'unverified', description });

interface Rule { id: string; name: string; channel_id: string; enabled: boolean; match: { categories: string[]; min_severity: string; detector_ids: string[] } }
interface Delivery { id: string; event: string; status: string }
interface Channel { id: string; name: string; kind: string; enabled: boolean }

const listItems = <T,>(d: unknown): T[] => {
  const x = d as { items?: T[] } | T[] | null;
  return Array.isArray(x) ? x : (x?.items ?? []);
};

test('notification rules: create in the console, send a test, read its delivery log, delete behind a confirm; an analyst is refused', async ({ page }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  const probe = await admin.get('/v1/notification-rules');
  skipIfMissing(probe, 'GET /v1/notification-rules');
  expect(probe.status, JSON.stringify(probe.error)).toBe(200);

  const channels = listItems<Channel>((await admin.get('/v1/notification-channels')).data);
  const channel = channels.find((c) => c.enabled);
  if (!channel) {
    unverified('no notification channel on this stack');
    return;
  }

  const name = `e2e-rule-${Date.now().toString(36)}`;
  const rulesNow = async () => listItems<Rule>((await admin.get('/v1/notification-rules')).data);
  let ruleId: string | null = null;
  try {
    await goTo(page, '/admin/notification-rules', /Notification rules/);

    // create through the dialog
    await page.getByRole('button', { name: 'Create rule' }).first().click();
    const dlg = page.getByRole('dialog', { name: 'Create a notification rule' });
    await dlg.getByLabel('Name', { exact: true }).fill(name);
    await dlg.getByLabel('Intrusion', { exact: true }).check();
    await dlg.getByLabel('Minimum severity').selectOption('high');
    await dlg.getByLabel('Send to channel').selectOption(channel.id);
    await dlg.getByRole('button', { name: 'Create rule' }).click();
    await confirmReauthIfAsked(page);
    await expect(dlg).toHaveCount(0, { timeout: 30_000 });

    // listed in the console, and the API holds the same match
    const row = page.getByRole('table', { name: 'Notification rules' }).locator('tbody', { hasText: name });
    await expect(row).toBeVisible({ timeout: 30_000 });
    await expect(row).toContainText('Intrusion');
    await expect(row).toContainText('high or worse');
    await expect(row).toContainText(channel.name);
    const stored = (await rulesNow()).find((r) => r.name === name);
    expect(stored, 'the new rule is in GET /v1/notification-rules').toBeTruthy();
    ruleId = stored!.id;
    expect(stored!.match.categories).toEqual(['intrusion']);
    expect(stored!.match.min_severity).toBe('high');
    expect(stored!.match.detector_ids).toEqual([]);
    expect(stored!.channel_id).toBe(channel.id);

    // send a test: the toast names the delivery, and the rule's delivery log lists that same delivery
    await row.getByRole('button', { name: `Send test for ${name}` }).click();
    const toast = page.getByText('Test sent').first();
    await expect(toast).toBeVisible({ timeout: 30_000 });
    await expect.poll(async () => listItems<Delivery>((await admin.get(`/v1/notification-rules/${ruleId}/deliveries`)).data).length, { timeout: 30_000 }).toBeGreaterThan(0);
    const deliveries = listItems<Delivery>((await admin.get(`/v1/notification-rules/${ruleId}/deliveries`)).data);
    const deliveryId = deliveries[0]!.id;
    const log = page.getByRole('table', { name: `Deliveries of ${name}` });
    await expect(log).toBeVisible({ timeout: 30_000 });
    await expect(log.locator(`tr[data-delivery-id="${deliveryId}"]`)).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText(deliveryId).first()).toBeVisible();

    // the log can be closed and reopened
    await row.getByRole('button', { name: `Delivery log for ${name}` }).click();
    await expect(log).toHaveCount(0);
    await row.getByRole('button', { name: `Delivery log for ${name}` }).click();
    await expect(log.locator(`tr[data-delivery-id="${deliveryId}"]`)).toBeVisible();

    // delete behind a confirm: cancel keeps it, confirm removes it
    await row.getByRole('button', { name: `Delete ${name}` }).click();
    const del = page.getByRole('dialog', { name: `Delete rule ${name}?` });
    await expect(del).toContainText('Past deliveries stay in the delivery log');
    await del.getByRole('button', { name: 'Cancel' }).click();
    await expect(row).toBeVisible();
    await row.getByRole('button', { name: `Delete ${name}` }).click();
    await page.getByRole('dialog', { name: `Delete rule ${name}?` }).getByRole('button', { name: 'Delete rule' }).click();
    await confirmReauthIfAsked(page);
    await expect(row).toHaveCount(0, { timeout: 30_000 });
    expect((await rulesNow()).some((r) => r.id === ruleId)).toBe(false);
    ruleId = null;
  } finally {
    if (ruleId) await api(page, 'DELETE', `/v1/notification-rules/${ruleId}`); // leave nothing behind if a step failed
    const left = (await rulesNow()).find((r) => r.name === name);
    if (left) await api(page, 'DELETE', `/v1/notification-rules/${left.id}`);
  }

  // an analyst: the API refuses and the page says Restricted
  await signOut(page);
  await signIn(page, 'analyst');
  expect((await api(page, 'GET', '/v1/notification-rules')).status).toBe(403);
  await goTo(page, '/admin/notification-rules', /Notification rules/);
  await expect(page.getByRole('heading', { name: 'Restricted' })).toBeVisible();
});
