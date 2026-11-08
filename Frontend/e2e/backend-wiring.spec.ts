import { expect, test } from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { api, apiLogin, as, bearer, confirmReauthIfAsked, goTo, requireLiveStack, signIn } from './support/live';
import { ingestOwnAlert } from './support/ingest';

/**
 * Backend-wired screens against the LIVE stack: real sign-in, real UI action, then an API check of the resulting state.
 * Nothing is mocked, stubbed or intercepted. Two behaviours depend on a real failure of a real dependency (a failed notification
 * delivery, a partial retention run); those tests act on one when the stack has one and otherwise say so in an annotation
 * instead of pretending: see the `unverified` annotations in the report.
 */
requireLiveStack();
test.setTimeout(240_000);
test.use({ trace: 'off' });

const unverified = (why: string) => test.info().annotations.push({ type: 'unverified', description: why });

test.describe('wired backend routes', () => {
  // GET /v1/connectors takes about a third of a second per connector (it computes each one's health), so every connector a test leaves behind slows the Integrations page for everyone
  // after it. The connector this spec creates is therefore deleted again, whatever the test did.
  let createdConnectorId: string | undefined;
  test.afterEach(async ({ page }) => {
    const id = createdConnectorId;
    createdConnectorId = undefined;
    if (!id) return;
    if (page.url() === 'about:blank') await page.goto('/login');
    const token = await apiLogin(page, 'admin');
    await api(page, 'DELETE', `/v1/connectors/${id}`, undefined, { Authorization: bearer(token) });
  });

  test('connector details: poll now, job history, settings with poll interval, write-only credential rotation', async ({ page }) => {
    const NAME = `E2E connector ${Date.now()}`;
    const ROTATED = `rotated-credential-${randomUUID()}`;
    await signIn(page, 'admin');
    await goTo(page, '/integrations', /Integrations/);
    await page.getByRole('button', { name: 'Add connector' }).click();
    const w = page.getByRole('dialog', { name: 'Add a connector' });
    await w.getByRole('radio', { name: /^Wazuh(?! active response)/ }).click(); // "Wazuh" (intake), not "Wazuh active response"
    await w.getByRole('button', { name: 'Next' }).click();
    await w.getByRole('checkbox', { name: /I have reviewed/ }).check();
    await w.getByRole('button', { name: 'Next' }).click();
    await w.getByLabel('Name', { exact: true }).fill(NAME);
    await w.getByLabel('Wazuh indexer URL').fill(process.env.E2E_WAZUH_URL ?? 'https://wazuh-indexer:9200');
    await w.getByLabel('Indexer credentials').fill(`triagepilot:${randomUUID()}`);
    await w.getByRole('button', { name: 'Create and test' }).click();
    // The test result is whatever the real connector test says (an unreachable host fails honestly); the wizard must show one of them.
    await expect(w.getByText(/Connection test passed|Connection test failed|Test failed/i).first()).toBeVisible({ timeout: 60_000 });
    await w.getByRole('button', { name: 'Close', exact: true }).click(); // step 3 offers Backfill / Close; "Done" exists only on the backfill step

    const admin = await as(page, 'admin');
    const conn = ((await admin.get<{ id: string; name: string }[]>('/v1/connectors')).data ?? []).find((c) => c.name === NAME);
    expect(conn, 'the connector was created through the UI').toBeTruthy();
    createdConnectorId = conn!.id;

    await page.getByRole('button', { name: `Details for ${NAME}` }).click({ timeout: 60_000 }); // the list is slow when the tenant holds many connectors
    const d = page.getByRole('dialog', { name: NAME });
    await d.getByRole('button', { name: 'Poll now' }).click();
    await expect(page.getByText('Poll queued')).toBeVisible({ timeout: 30_000 });
    await expect(d.getByRole('table', { name: 'Connector jobs' })).toBeVisible();

    await d.getByRole('tab', { name: 'Settings' }).click();
    await d.getByLabel('Poll interval (seconds)').fill('5');
    await expect(d.getByText('At least 15.')).toBeVisible();
    await d.getByLabel('Poll interval (seconds)').fill('120');
    await d.getByRole('button', { name: 'Save changes' }).click();
    await expect(page.getByText('Connector updated')).toBeVisible();
    const after = (await admin.get<{ id: string; config?: { poll_interval_s?: number } }[]>('/v1/connectors')).data!.find((c) => c.id === conn!.id)!;
    expect(JSON.stringify(after)).toContain('120');

    await d.getByRole('tab', { name: 'Credentials and TLS' }).click();
    const field = d.getByLabel('New credential');
    await expect(field).toHaveAttribute('type', 'password');
    await field.fill(ROTATED);
    await d.getByRole('button', { name: 'Rotate credential' }).click();
    await confirmReauthIfAsked(page);
    await expect(page.getByText('Credential rotated')).toBeVisible();
    await expect(page.locator('input[name^="tp-rotate-"]')).toHaveValue('');
    expect(await page.content()).not.toContain(ROTATED);
    // write-only on the API side too: no endpoint returns the credential
    expect(JSON.stringify((await admin.get<unknown[]>('/v1/connectors')).data)).not.toContain(ROTATED);
    // leave the throw-away connector paused so it does not poll an unreachable host
    await d.getByRole('button', { name: 'Close' }).click().catch(() => page.keyboard.press('Escape'));
    const pause = await admin.post(`/v1/connectors/${conn!.id}/pause`);
    expect([200, 201, 204, 404, 405, 409]).toContain(pause.status);
  });

  test('raw payload: untrusted monospace text with hash and received time, never rendered as HTML', async ({ page }) => {
    // Hostile-looking markup goes through the real ingest pipeline inside an event's log text.
    const MARKUP = '<img src=x onerror="document.title=1337"><b>bold</b>';
    await page.goto('/login');
    const own = await ingestOwnAlert(page, { extraLog: MARKUP });
    await signIn(page, 'responder');
    await page.goto(`/alerts/${own.alert.id}`);
    await page.getByRole('button', { name: /Fields & integrity/ }).first().click();
    await page.getByRole('button', { name: 'View raw payload' }).first().click();
    const raw = page.getByRole('region', { name: 'Raw payload (untrusted content)' }).first();
    await expect(raw.getByText('Untrusted content', { exact: true })).toBeVisible();
    await expect(raw.getByTestId('raw-sha256')).toHaveText(/^[0-9a-f]{64}$/);
    await expect(raw.getByTestId('raw-payload')).toContainText('<img src=x onerror=');
    await expect(raw.locator('img')).toHaveCount(0);
    await expect(raw.locator('b')).toHaveCount(0);
    await expect(raw.getByRole('button', { name: 'Copy' })).toBeVisible();
    expect(await page.title(), 'the markup must not have executed').not.toBe('1337');
  });

  test('a failed notification delivery can be retried', async ({ page }) => {
    await signIn(page, 'admin');
    const admin = await as(page, 'admin');
    const failed = await admin.get<{ id: string; status: string; attempts?: number }[]>('/v1/notification-deliveries?limit=100');
    const row = (failed.data ?? []).find((d) => d.status === 'failed');
    if (!row) {
      unverified('no failed notification delivery exists on this stack. A real one needs a real outage of a real sink (booked with the supervisor), not a stub.');
      test.skip(true, 'no failed delivery on this stack');
    }
    await goTo(page, '/admin/notifications', /Notifications/);
    await page.getByRole('button', { name: `Retry delivery ${row!.id}` }).click();
    await expect(page.getByText(/Delivered on retry|Retry queued|Retried/)).toBeVisible({ timeout: 30_000 });
    const after = (await admin.get<{ id: string; status: string; attempts?: number }[]>('/v1/notification-deliveries?limit=100')).data!.find((d) => d.id === row!.id);
    expect(after, 'the delivery is still listed').toBeTruthy();
    expect((after!.attempts ?? 0) > (row!.attempts ?? 0) || after!.status !== 'failed').toBe(true);
  });
});

test.describe('backend item 12', () => {
  test('retention: Run now, run history with per-class results, retry a partial run', async ({ page }) => {
    await signIn(page, 'admin');
    const admin = await as(page, 'admin');
    await goTo(page, '/admin/compliance', /compliance/i);
    await page.getByRole('tab', { name: 'Retention' }).click();
    const runsBefore = (await admin.get<{ id: string }[]>('/v1/admin/retention/runs')).data ?? [];
    await page.getByRole('button', { name: 'Run now' }).click();
    await confirmReauthIfAsked(page);
    await expect(page.getByText('Retention run queued')).toBeVisible();
    const table = page.getByRole('table', { name: 'Retention runs' });
    // wait for the new run to finish: it is Succeeded, Partial or Failed, whatever the real storage layer did
    let run: { id: string; status: string; results: Record<string, unknown> } | undefined;
    await expect
      .poll(
        async () => {
          const all = (await admin.get<{ id: string; status: string; results: Record<string, unknown> }[]>('/v1/admin/retention/runs')).data ?? [];
          run = all.find((r) => !runsBefore.some((b) => b.id === r.id));
          return run?.status;
        },
        { timeout: 120_000 },
      )
      .toMatch(/^(succeeded|partial|failed)$/);
    expect(Object.keys(run!.results).length, 'per-class results are reported').toBeGreaterThan(0);
    await expect(table.getByText(/Succeeded|Partial|Failed/).first()).toBeVisible();
    if (run!.status !== 'partial') {
      unverified(`the real run ended '${run!.status}', not 'partial': the retry-a-partial-run half needs a real storage failure and was not exercised.`);
      return;
    }
    await table.getByRole('button', { name: new RegExp(`^Retry retention run ${run!.id}`) }).click();
    await expect(page.getByText('Retry queued')).toBeVisible();
    await expect.poll(async () => ((await admin.get<{ retry_of?: string | null }[]>('/v1/admin/retention/runs')).data ?? []).some((r) => r.retry_of === run!.id), { timeout: 120_000 }).toBe(true);
  });

  test('a finished data export downloads as a zip', async ({ page }) => {
    await signIn(page, 'admin');
    const admin = await as(page, 'admin');
    await goTo(page, '/admin/compliance', /compliance/i);
    await page.getByRole('tab', { name: 'Data export' }).click();
    const before = (await admin.get<{ id: string }[]>('/v1/admin/exports')).data ?? [];
    await page.getByRole('button', { name: 'Start full export' }).click();
    await confirmReauthIfAsked(page);
    const btn = page.getByRole('button', { name: /^Download export / });
    await expect(btn.first()).toBeVisible({ timeout: 180_000 });
    const created = ((await admin.get<{ id: string; status: string }[]>('/v1/admin/exports')).data ?? []).find((e) => !before.some((b) => b.id === e.id));
    expect(created, 'the export exists on the API').toBeTruthy();
    const req = page.waitForRequest((r) => /\/v1\/admin\/exports\/[^/]+\/download$/.test(r.url()));
    const dl = page.waitForEvent('download');
    await btn.first().click();
    await req;
    const d = await dl;
    expect(d.suggestedFilename()).toMatch(/^triagepilot-export-.*\.zip$/);
    const p = await d.path();
    const { readFileSync } = await import('node:fs');
    expect(readFileSync(p!).subarray(0, 2).toString()).toBe('PK'); // a real zip
  });
});
