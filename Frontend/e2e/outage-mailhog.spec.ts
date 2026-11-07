import { execFileSync } from 'node:child_process';
import { expect, test } from '@playwright/test';
import { api, apiLogin, bearer, confirmReauthIfAsked, goTo, reauthPassword, requireLiveStack, signIn } from './support/live';

/**
 * A REAL outage of a REAL sink: the stack's own MailHog is stopped, a real event raises a real notification that cannot be delivered, the delivery is given up (dead),
 * MailHog comes back, the operator retries it in the console and the mail arrives. Nothing is stubbed.
 *
 * OPT IN (E2E_OUTAGE=1): it stops a service of the stack for a few minutes, so it runs only in a window booked with the stack's operator and when no heavy job is running.
 * The spec restarts MailHog itself, in a `finally`, and waits until it answers again. Docker is reached with E2E_DOCKER (default "wsl -d aura-docker -- docker"),
 * the container is E2E_MAILHOG_CONTAINER (default tp-prod-mailhog-1) and its web API is E2E_MAILHOG_URL (default http://127.0.0.1:8026).
 *
 * How a delivery really dies: the API retries a failed delivery on a backoff of 30 s, 2 min, 10 min, 30 min and 2 h and gives up after the sixth failure (about 3 hours), or at once when the
 * failure is permanent. Observed on this stack (run 2): with MailHog's container stopped its name no longer resolves, and the API treats that as permanent (outbound_blocked), so the delivery is
 * dead at once. The spec accepts both shapes: if a delivery is only retrying, it does not wait three hours and does not shorten the backoff; the operator DISABLES the channel, the next attempt
 * finds a disabled channel (a permanent failure) and the delivery is dead; the channel is enabled again later. Either way the sink comes back and the retry is the console's own
 * "Retry delivery" button (the API only retries a dead delivery of a real event, never a test).
 */
requireLiveStack();
test.setTimeout(900_000);
test.use({ trace: 'off' });

const DOCKER = (process.env.E2E_DOCKER ?? 'wsl -d aura-docker -- docker').split(/\s+/);
const CONTAINER = process.env.E2E_MAILHOG_CONTAINER ?? 'tp-prod-mailhog-1';
const HOG = process.env.E2E_MAILHOG_URL ?? 'http://127.0.0.1:8026';
const docker = (...args: string[]) => execFileSync(DOCKER[0]!, [...DOCKER.slice(1), ...args], { encoding: 'utf8', timeout: 120_000 }).trim();
const stamp = () => `e2e-${Date.now().toString(36)}`;

async function hogUp(request: import('@playwright/test').APIRequestContext): Promise<boolean> {
  const r = await request.get(`${HOG}/api/v2/messages?limit=1`, { timeout: 4_000 }).catch(() => null);
  return !!r && r.ok();
}

test('failed notification delivery: a real MailHog outage, the delivery is given up, the sink returns, the console retries it, the mail arrives', async ({ page, request }) => {
  if (process.env.E2E_OUTAGE !== '1') {
    test.info().annotations.push({ type: 'unverified', description: 'opt-in outage test (E2E_OUTAGE=1): it stops the stack\'s MailHog and needs a booked window' });
    test.skip(true, 'outage window not booked (E2E_OUTAGE=1 not set)');
  }
  expect(await hogUp(request), `MailHog must be up and reachable at ${HOG} before the outage starts`).toBe(true);

  await signIn(page, 'admin');
  const adminToken = await apiLogin(page, 'admin');
  const H = { Authorization: bearer(adminToken) };
  const reauth = await api<{ reauth_token: string }>(page, 'POST', '/v1/auth/reauth', { password: reauthPassword() }, H);
  expect(reauth.status).toBe(200);
  const HR = { ...H, 'X-Reauth-Token': reauth.data!.reauth_token };

  const name = `${stamp()} outage`;
  const recipient = `${stamp()}@e2e.scan.example`;
  let channelId: string | undefined;
  let stopped = false;
  let disabledByTest = false;
  try {
    // 1. a channel on the stack's MailHog, created in the console; a baseline test delivery proves the sink works
    await goTo(page, '/admin/notifications', /Notifications/);
    await page.getByRole('button', { name: 'Add channel' }).click();
    const d = page.getByRole('dialog', { name: 'Add a notification channel' });
    await d.getByRole('radio', { name: /^Email/ }).click();
    await d.getByLabel('Name', { exact: true }).fill(name);
    await d.getByLabel('Recipients', { exact: true }).fill(recipient);
    await d.getByLabel('From address', { exact: true }).fill('triagepilot@e2e.scan.example');
    await d.getByLabel('SMTP server', { exact: true }).fill(process.env.E2E_SMTP_HOST ?? 'mailhog');
    await d.getByLabel('Port', { exact: true }).fill(process.env.E2E_SMTP_PORT ?? '1025');
    await d.getByLabel('Encryption', { exact: true }).selectOption('none');
    await d.getByRole('checkbox', { name: /Page created/ }).uncheck(); // report.ready only: one real event, one delivery
    await d.getByRole('checkbox', { name: /Critical incident/ }).uncheck();
    await d.getByRole('checkbox', { name: /Report ready/ }).check();
    await d.getByRole('button', { name: 'Save channel' }).click();
    await confirmReauthIfAsked(page);
    await expect(page.getByText('Channel created')).toBeVisible({ timeout: 30_000 });
    const made = ((await api<{ id: string; name: string }[]>(page, 'GET', '/v1/notification-channels', undefined, H)).data ?? []).find((c) => c.name === name);
    expect(made, 'the channel is listed').toBeTruthy();
    channelId = made!.id;
    await page.getByRole('button', { name: `Send a test to ${name}` }).click();
    await expect(page.getByText('Test delivered')).toBeVisible({ timeout: 60_000 });

    // 2. the outage: MailHog is stopped
    docker('stop', CONTAINER);
    stopped = true;
    await expect.poll(() => hogUp(request), { timeout: 30_000 }).toBe(false);

    // 3. a real event while the sink is down: a real SOC-metrics report is generated by the API, so report.ready is notified; the delivery cannot be sent and is retrying
    const now = new Date();
    const rep = await api(page, 'POST', '/v1/reports', { type: 'soc_metrics', title: `${name} report`, params: { window_from: new Date(now.getTime() - 7 * 86_400_000).toISOString(), window_to: now.toISOString(), timezone: 'UTC', include_ai_summary: false } }, H);
    expect(rep.status, JSON.stringify(rep.error)).toBe(202);
    let delivery: { id: string; status: string; attempts: number; event: string } | undefined;
    await expect.poll(async () => {
      const rows = (await api<{ id: string; status: string; attempts: number; event: string }[]>(page, 'GET', `/v1/notification-deliveries?channel_id=${channelId}&limit=50`, undefined, H)).data ?? [];
      delivery = rows.find((r) => r.event === 'report.ready');
      return delivery ? `${delivery.status}` : 'none';
    }, { timeout: 180_000, intervals: [3_000] }).toMatch(/^(retrying|queued|dead)$/);
    expect(delivery!.event).toBe('report.ready');
    await goTo(page, '/admin/notifications', /Notifications/);
    const deliveryOf = async () => ((await api<{ id: string; status: string }[]>(page, 'GET', `/v1/notification-deliveries?channel_id=${channelId}&limit=50`, undefined, H)).data ?? []).find((r) => r.id === delivery!.id)?.status;
    if (delivery!.status !== 'dead') {
      // The sink's own address answered with a temporary failure and the API is retrying on its backoff (30 s, 2 min, 10 min, 30 min, 2 h): nothing for a person to retry yet.
      expect(await page.getByRole('button', { name: `Retry delivery ${delivery!.id}` }).count(), 'a delivery that is only retrying is not retryable by hand').toBe(0);
      // The operator disables the channel while it is retrying: the next attempt is a permanent failure and the delivery is dead.
      const off = await api(page, 'PATCH', `/v1/notification-channels/${channelId}`, { enabled: false }, HR);
      expect(off.status, JSON.stringify(off.error)).toBe(200);
      await expect.poll(deliveryOf, { timeout: 240_000, intervals: [5_000] }).toBe('dead');
      disabledByTest = true;
    }
    expect(await deliveryOf(), 'the delivery is given up').toBe('dead');

    // 5. the sink is back (restarted here, not left to a finally) and the channel is enabled again
    docker('start', CONTAINER);
    stopped = false;
    await expect.poll(() => hogUp(request), { timeout: 120_000, intervals: [2_000] }).toBe(true);
    if (disabledByTest) {
      const on = await api(page, 'PATCH', `/v1/notification-channels/${channelId}`, { enabled: true }, HR);
      expect(on.status, JSON.stringify(on.error)).toBe(200);
    }

    // 6. the console retries the dead delivery; the background sender delivers it; the mail is in MailHog
    await goTo(page, '/admin/notifications', /Notifications/);
    await page.getByRole('button', { name: `Retry delivery ${delivery!.id}` }).click();
    await expect(page.getByText(/Delivered on retry|Retry queued/)).toBeVisible({ timeout: 30_000 });
    await expect.poll(async () => ((await api<{ id: string; status: string }[]>(page, 'GET', `/v1/notification-deliveries?channel_id=${channelId}&limit=50`, undefined, H)).data ?? []).find((r) => r.id === delivery!.id)?.status, { timeout: 180_000, intervals: [5_000] }).toBe('delivered');
    const found = await request.get(`${HOG}/api/v2/search?kind=to&query=${encodeURIComponent(recipient)}`);
    expect(found.ok()).toBe(true);
    expect(((await found.json()) as { total: number }).total, 'the retried notification arrived in MailHog').toBeGreaterThan(0);
  } finally {
    if (stopped) {
      docker('start', CONTAINER); // never leave the stack's mail sink down
      await expect.poll(() => hogUp(request), { timeout: 180_000, intervals: [2_000] }).toBe(true);
    }
    if (channelId) {
      const r = await api<{ reauth_token: string }>(page, 'POST', '/v1/auth/reauth', { password: reauthPassword() }, H).catch(() => null);
      await api(page, 'DELETE', `/v1/notification-channels/${channelId}`, undefined, r?.data ? { ...H, 'X-Reauth-Token': r.data.reauth_token } : H);
    }
  }
});
