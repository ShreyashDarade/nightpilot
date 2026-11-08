import { expect, test, type Page } from '@playwright/test';
import { api, apiDeleteReauth, as, bearer, confirmReauthIfAsked, goTo, requireLiveStack, signIn } from './support/live';

/**
 * The six console-only flows, driven through the real UI on the LIVE stack, each followed by a check of the API's own state.
 * No route interception, no stubs, no invented data. What a test creates it removes (or restores) in `finally`; what the
 * API cannot remove (audit rows, a revoked SCIM token row) stays and is named in the test.
 *
 *   1 connector wizard        creates a real `webhook` (push intake) connector through the four-step wizard
 *   2 SCIM tokens             creates a token, USES it against /scim/v2/Users, revokes it, sees the 401
 *   3 notification channel    creates an email channel, sends a real test delivery, looks for the mail in MailHog
 *   4 portal comments off     turns the setting off in the console, a customer's comment is refused, setting restored
 *   5 scoring-policy pack     enables a not-yet-validated rule pack through the UI and restores the setting
 *   6 pseudonymisation off    turns it off through the confirm dialog + re-authentication, then restores it
 *
 * A test that needs a condition the stack does not have (no candidate pack, MailHog not reachable from the test host)
 * records an `unverified` annotation and says why; it never fakes the condition.
 */
requireLiveStack();
test.setTimeout(180_000);
test.use({ trace: 'off' });

const stamp = () => `e2e-${Date.now().toString(36)}`;
const unverified = (why: string) => test.info().annotations.push({ type: 'unverified', description: why });

test('connector wizard: creates a webhook (push) connector from its manifest, tests it, and the API lists it', async ({ page }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  const name = `${stamp()} webhook`;
  let id: string | undefined;
  try {
    await goTo(page, '/integrations', /Integrations/);
    await page.getByRole('button', { name: 'Add connector' }).click();
    const w = page.getByRole('dialog', { name: 'Add a connector' });
    await w.getByRole('radio', { name: /^Webhook \(push\)/ }).click();
    await w.getByRole('button', { name: 'Next' }).click();
    await expect(w.getByRole('heading', { name: 'Required scopes' })).toBeVisible();
    await w.getByLabel(/I have reviewed the scopes/).check();
    await w.getByRole('button', { name: 'Next' }).click();
    await w.getByLabel('Name', { exact: true }).fill(name);
    await w.getByRole('button', { name: 'Create and test' }).click();
    await expect(w.getByText(/^Created/)).toBeVisible({ timeout: 60_000 });
    await expect(w.getByRole('status')).toContainText(/Connection test (passed|failed)/, { timeout: 60_000 });
    const list = await admin.get<{ id: string; name: string; type: string }[]>('/v1/connectors');
    expect(list.status).toBe(200);
    const made = list.data!.find((c) => c.name === name);
    expect(made, 'the connector the wizard created is in GET /v1/connectors').toBeTruthy();
    id = made!.id;
    expect(made!.type).toBe('webhook');
    await w.getByRole('button', { name: 'Close', exact: true }).click();
    await expect(page.getByText(name).first()).toBeVisible({ timeout: 60_000 }); // the list is slow when the tenant holds many connectors (about 0.3 s each)
  } finally {
    if (id) await api(page, 'DELETE', `/v1/connectors/${id}`, undefined, { Authorization: bearer(await tokenOf(page)) });
  }
});

test('SCIM tokens: create, use the token against /scim/v2/Users, revoke it, and the token is refused', async ({ page }) => {
  await signIn(page, 'admin');
  const name = stamp();
  await goTo(page, '/admin/users', /Users/);
  await page.getByRole('tab', { name: 'SCIM tokens' }).click();
  await page.getByRole('button', { name: 'New token' }).click();
  const dlg = page.getByRole('dialog', { name: 'New SCIM token' });
  await dlg.getByLabel('Name', { exact: true }).fill(name);
  await dlg.getByRole('button', { name: 'Create token' }).click();
  await confirmReauthIfAsked(page);
  const shown = page.getByRole('dialog', { name: 'SCIM token created' });
  await expect(shown).toBeVisible({ timeout: 60_000 });
  const token = (await shown.getByLabel('New SCIM token').innerText()).trim(); // held in memory only, never logged
  expect(token).toMatch(/^tpscim\./);
  const last4 = token.slice(-4);
  await shown.getByRole('button', { name: /stored it/ }).click();

  // The API lists the token by its last four characters only.
  const admin = await as(page, 'admin');
  const toks = await admin.get<Record<string, unknown>[]>('/v1/admin/scim/tokens');
  expect(toks.status).toBe(200);
  const mine = toks.data!.find((t) => t.name === name);
  expect(mine, 'the new token is listed').toBeTruthy();
  expect(mine!.last4).toBe(last4);
  expect(JSON.stringify(toks.data)).not.toContain(token);

  // A real provisioning call with the token.
  const scim = (t: string) => api(page, 'GET', '/scim/v2/Users?count=1', undefined, { Authorization: bearer(t), Accept: 'application/scim+json' });
  expect((await scim(token)).status).toBe(200);

  // Revoke through the UI.
  await page.getByRole('button', { name: `Revoke token ending ${last4}` }).click();
  await confirmReauthIfAsked(page);
  await expect(page.getByText('SCIM token revoked')).toBeVisible({ timeout: 30_000 });
  expect((await scim(token)).status).toBe(401);
  // The revoked row stays in the list (tokens cannot be deleted); it is marked Revoked.
  await expect(page.getByText(name).first()).toBeVisible();
});

test('notification channel: create an email channel in the UI, send a real test delivery, and look for the mail in MailHog', async ({ page, request }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  const name = `${stamp()} email`;
  const recipient = `${stamp()}@e2e.scan.example`;
  let id: string | undefined;
  try {
    await goTo(page, '/admin/notifications', /Notifications/);
    await page.getByRole('button', { name: 'Add channel' }).click();
    const d = page.getByRole('dialog', { name: 'Add a notification channel' });
    await d.getByRole('radio', { name: /^Email/ }).click();
    await d.getByLabel('Name', { exact: true }).fill(name);
    await d.getByLabel('Recipients').fill(recipient);
    // The stack's own SMTP stand-in (compose service mailhog, plain SMTP on 1025; it is on the outbound allow-list).
    await d.getByLabel('From address', { exact: true }).fill('triagepilot@e2e.scan.example');
    await d.getByLabel('SMTP server', { exact: true }).fill(process.env.E2E_SMTP_HOST ?? 'mailhog');
    await d.getByLabel('Port', { exact: true }).fill(process.env.E2E_SMTP_PORT ?? '1025');
    await d.getByLabel('Encryption', { exact: true }).selectOption('none');
    await d.getByRole('button', { name: 'Save channel' }).click();
    await confirmReauthIfAsked(page); // creating a channel is a re-authentication moment in the API
    await expect(page.getByText('Channel created')).toBeVisible({ timeout: 30_000 });

    const list = await admin.get<{ id: string; name: string; kind: string; config: Record<string, unknown> }[]>('/v1/notification-channels');
    const made = list.data!.find((c) => c.name === name);
    expect(made, 'the channel is in GET /v1/notification-channels').toBeTruthy();
    id = made!.id;
    expect(made!.kind).toBe('email');
    expect(made!.config.to).toEqual([recipient]);
    expect(Object.keys(made!.config).filter((k) => /password|secret|webhook_url/.test(k) && !k.endsWith('_set'))).toEqual([]); // write-only secrets never come back

    await page.getByRole('button', { name: `Send a test to ${name}` }).click();
    let delivery: { status: string; error?: string | null } | undefined;
    await expect
      .poll(async () => {
        const r = await admin.get<{ channel_id: string; status: string; error?: string | null }[]>(`/v1/notification-deliveries?channel_id=${id}&limit=5`);
        delivery = r.data?.find((x) => x.channel_id === id);
        return delivery?.status ?? 'none';
      }, { timeout: 90_000, intervals: [2_000] })
      .not.toBe('none');
    // Whatever the stack really did is what the console must show: delivered, failed or retrying; no outcome is assumed.
    expect(['delivered', 'failed', 'retrying']).toContain(delivery!.status);

    // MailHog's HTTP API is on the host's loopback (compose: 127.0.0.1:${TP_MAILHOG_UI_PORT:-8026}); the test host may not reach it.
    const hog = process.env.E2E_MAILHOG_URL ?? 'http://127.0.0.1:8026';
    const msgs = await request.get(`${hog}/api/v2/search?kind=to&query=${encodeURIComponent(recipient)}`).catch(() => null);
    if (!msgs || !msgs.ok()) unverified(`MailHog not reachable at ${hog} from the test host: delivery status is ${delivery!.status}, the arrival of the mail was not checked`);
    else {
      const j = (await msgs.json()) as { total: number };
      if (delivery!.status === 'delivered') expect(j.total, 'a delivered test notification is in MailHog').toBeGreaterThan(0);
      else unverified(`the stack reports the delivery as ${delivery!.status}`);
    }
  } finally {
    if (id) {
      const del = await apiDeleteReauth(page, `/v1/notification-channels/${id}`, { Authorization: bearer(await tokenOf(page)) });
      // a channel that cannot be removed must be seen, not silently left behind
      if (del.status >= 300) test.info().annotations.push({ type: 'leftover', description: `the channel ${id} was NOT deleted: ${del.status} ${JSON.stringify(del.error)}` });
      expect(del.status, `deleting the test channel: ${JSON.stringify(del.error)}`).toBeLessThan(300);
    }
  }
});

test('portal comments off: the setting is changed in the console and a customer comment is refused, then the setting is restored', async ({ page, browser }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  const before = (await admin.get<{ comments_enabled: boolean }>('/v1/admin/portal')).data!.comments_enabled;
  const toggle = () => page.getByRole('switch', { name: /Customers may comment on their cases/ });
  const setTo = async (want: boolean) => {
    await goTo(page, '/admin/users', /Users/);
    await page.getByRole('tab', { name: 'Customer portal' }).click();
    await expect(toggle()).toBeVisible();
    if ((await toggle().getAttribute('aria-checked')) !== String(want)) await toggle().click();
    await expect(toggle()).toHaveAttribute('aria-checked', String(want));
    await expect.poll(async () => (await admin.get<{ comments_enabled: boolean }>('/v1/admin/portal')).data!.comments_enabled).toBe(want);
  };
  try {
    await setTo(false);
    // A customer on the same tenant, in their own browser context.
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: process.env.E2E_BASE_URL });
    const cp = await ctx.newPage();
    try {
      await signIn(cp, 'viewer');
      const viewer = await as(cp, 'viewer');
      const cases = await viewer.get<{ id: string }[]>('/v1/cases?limit=1');
      expect(cases.status).toBe(200);
      const c = cases.data?.[0];
      if (!c) return unverified('the customer sees no case in this tenant: nothing to comment on');
      const text = `${stamp()} portal comment while comments are off`;
      await goTo(cp, `/portal/cases/${c.id}`, undefined);
      await cp.getByLabel('Add a comment for your SOC team').fill(text);
      await cp.getByRole('button', { name: 'Send comment' }).click();
      await expect(cp.getByText('Comments are turned off').first()).toBeVisible({ timeout: 30_000 });
      const detail = await viewer.get<{ timeline: { body?: string | null }[] }>(`/v1/cases/${c.id}`);
      expect(JSON.stringify(detail.data?.timeline ?? [])).not.toContain(text); // the refused comment was not stored
    } finally {
      await ctx.close();
    }
  } finally {
    await setTo(before);
  }
});

test('scoring policy: a not-yet-validated rule pack is enabled in the console, the effective policy changes, and the setting is restored', async ({ page }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  type Scoring = { rule_packs: string[]; effective_policy_version?: string | null; available: { id: string; status: string; enabled: boolean }[] };
  const before = await admin.get<Scoring>('/v1/admin/scoring');
  expect(before.status).toBe(200);
  const pack = before.data!.available.find((p) => p.status !== 'validated' && !p.enabled);
  if (!pack) return unverified('this stack serves no opt-in rule pack that is not yet validated and switched off');
  const sw = () => page.getByRole('switch', { name: `Rule pack ${pack.id}` });
  try {
    await goTo(page, '/admin/ai', /AI/);
    await expect(page.getByText(/not yet validated on held-out data/).first()).toBeVisible();
    await sw().click();
    await expect(page.getByText(`Rule pack ${pack.id} enabled`)).toBeVisible({ timeout: 30_000 });
    const on = (await admin.get<Scoring>('/v1/admin/scoring')).data!;
    expect(on.rule_packs).toContain(pack.id);
    expect(on.available.find((p) => p.id === pack.id)!.enabled).toBe(true);
    expect(on.effective_policy_version).not.toBe(before.data!.effective_policy_version);
  } finally {
    const cur = (await admin.get<Scoring>('/v1/admin/scoring')).data!;
    if (cur.rule_packs.includes(pack.id)) {
      await goTo(page, '/admin/ai', /AI/);
      await sw().click();
      await expect(page.getByText(`Rule pack ${pack.id} disabled`)).toBeVisible({ timeout: 30_000 });
    }
    const after = (await admin.get<Scoring>('/v1/admin/scoring')).data!;
    expect(after.rule_packs).toEqual(before.data!.rule_packs);
  }
});

test('pseudonymisation off: needs the confirm dialog and a re-authentication, is stored, and is restored', async ({ page }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  type Settings = Record<string, unknown> & { version: number; pseudonymize_entities?: boolean };
  const before = (await admin.get<Settings>('/v1/ai/settings')).data!;
  if (before.pseudonymize_entities === false) return unverified('pseudonymisation is already off on this stack; not changed');
  const restore = async () => {
    const cur = (await admin.get<Settings>('/v1/ai/settings')).data!;
    if (cur.pseudonymize_entities === false) {
      const { tenant_id: _t, version: _v, updated_by: _u, updated_at: _a, ...body } = before;
      void _t; void _v; void _u; void _a;
      const r = await admin.put('/v1/ai/settings', { ...body, pseudonymize_entities: true }, { 'If-Match': String(cur.version) });
      expect(r.status, JSON.stringify(r.error)).toBe(200);
    }
  };
  try {
    await goTo(page, '/admin/ai', /AI/);
    await page.getByRole('switch', { name: 'Pseudonymize entities' }).click();
    const warn = page.getByRole('dialog', { name: 'Send raw entity values to hosted models?' });
    await expect(warn).toBeVisible();
    await warn.getByRole('button', { name: 'Turn off pseudonymization' }).click();
    await expect(page.getByText('Off: raw entity values reach the provider.')).toBeVisible();
    await page.getByRole('button', { name: 'Save settings' }).click();
    await confirmReauthIfAsked(page);
    await expect(page.getByText('AI settings saved')).toBeVisible({ timeout: 30_000 });
    const after = (await admin.get<Settings>('/v1/ai/settings')).data!;
    expect(after.pseudonymize_entities).toBe(false);
    expect(after.version).toBeGreaterThan(before.version);
  } finally {
    await restore();
  }
});

/** The console's own bearer token (from its storage), for DELETE calls the shared helper does not wrap. Never logged. */
async function tokenOf(page: Page): Promise<string> {
  return page.evaluate(() => localStorage.getItem('tp_token') ?? '');
}
