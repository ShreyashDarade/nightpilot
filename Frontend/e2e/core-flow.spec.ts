import { expect, test, type Page } from '@playwright/test';
import { BASE_URL, api, bearer, reauthPassword, requireLiveStack, signIn } from './support/live';
import { ingestOwnAlert, type OwnAlert } from './support/ingest';

/**
 * The core flow on the live stack (real API, real database, real AI plane): an analyst investigates an alert, escalates and
 * proposes host isolation; a manager approves and executes under separation of duties; the audit log shows it. Also: the AI
 * model settings round trip, every screen renders without console errors, and the Phase 2 screens (hunting, intel, reports).
 *
 * Repeatable without a reseed: before the core flow the spec ingests its OWN Wazuh-shaped PowerShell -> LSASS chain
 * (POST /v1/ingest/events as the SOC manager, who holds ingest:write) on a host, user and agent that are unique to this run,
 * so the alert fingerprint is new every time. The deterministic investigation scores that chain true-positive and proposes
 * isolate_host on the run's own host.
 */
requireLiveStack();
test.setTimeout(240_000);
// Trace capture hangs context teardown after the workbench's streamed (SSE) responses; failures still produce the error-context snapshot.
test.use({ trace: 'off' });

let own: OwnAlert;
test.beforeAll(async ({ browser }) => {
  const page = await browser.newPage({ baseURL: BASE_URL, ignoreHTTPSErrors: true }); // browser.newPage() does not inherit the config's `use`
  try {
    await page.goto('/login');
    own = await ingestOwnAlert(page);
  } finally {
    await page.close();
  }
});

/** Lets queries resolve: most screens poll, so 'networkidle' never fires. */
const settle = async (page: Page) => {
  await page.locator('main').waitFor();
  await page.waitForTimeout(1800);
};

/** Keyboard hold (Space): immune to layout shifts from polling re-renders, which cancel a pointer hold. */
async function hold(page: Page, button: ReturnType<Page['getByRole']>, ms: number) {
  await button.scrollIntoViewIfNeeded();
  await button.focus();
  await page.keyboard.down(' ');
  await page.waitForTimeout(ms);
  await page.keyboard.up(' ');
}

test('L2 investigates, escalates and proposes isolation; a manager approves and executes; the audit log shows it', async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on('console', (m) => m.type() === 'error' && consoleErrors.push(m.text()));
  // L2: this run's own alert -> start investigation -> cited findings and an isolate_host proposal on its host.
  await signIn(page, 'responder');
  const proposals = page.getByRole('region', { name: 'AI-proposed actions' }).locator('div.glass-ai');
  const alert = own.alert;
  await page.goto(`/alerts/${alert.id}`);
  await page.getByRole('button', { name: /Start AI investigation|Re-run investigation/ }).click();
  await expect(page.getByRole('region', { name: 'Investigation execution graph' })).toBeVisible(); // opens the live workbench
  await expect(page.getByText(/Verified|Needs review/).first()).toBeVisible({ timeout: 120_000 });
  await expect(page.getByText('AI · generated').first()).toBeVisible();
  await expect(page.getByRole('button', { name: /^Evidence \d+/ }).first()).toBeVisible();
  await page.goto(`/alerts/${alert.id}`);
  await expect(proposals.filter({ hasText: 'Isolate host' }).first()).toBeVisible({ timeout: 30_000 });

  // escalate to a case
  await page.getByRole('button', { name: 'Escalate to case' }).click();
  await page.getByRole('dialog', { name: 'Escalate to case' }).getByRole('button', { name: 'Create case' }).click();
  await expect(page.getByRole('region', { name: 'Case summary' })).toBeVisible(); // lands on the new case
  await page.goto(`/alerts/${alert.id}`);
  await expect(page.getByRole('button', { name: 'Escalated' })).toBeVisible();

  // propose isolation from the AI proposal (a request only; nothing executes)
  await expect(proposals.first()).toBeVisible();
  const proposal = proposals.filter({ hasText: 'Isolate host' }).first();
  const label = 'Isolate host';
  const target = (await proposal.locator('span.font-mono').first().innerText()).trim();
  expect(target).toBe(own.host);
  await proposal.getByRole('button', { name: 'Request approval' }).click();
  await expect(proposal.getByText('Requested')).toBeVisible();

  // self-approval is blocked (separation of duties)
  await page.goto('/automation');
  const card = page.locator('article').filter({ hasText: label }).filter({ hasText: target }).first();
  await expect(card.getByText('You can’t approve your own request.')).toBeVisible();
  await expect(card.getByRole('button', { name: /Hold to approve/ })).toBeDisabled();
  const actionId = (await card.locator('p').first().innerText()).split('·')[0]!.trim();

  // manager: hold to approve (re-auth if policy asks), then execute
  await page.evaluate(() => localStorage.clear());
  await signIn(page, 'manager');
  await page.goto('/automation');
  const mcard = page.locator('article').filter({ hasText: actionId }).first();
  await mcard.getByLabel(/Decision rationale/).fill('E2E: verified findings, host isolation is proportionate.');
  await hold(page, mcard.getByRole('button', { name: /Hold to approve/ }), 1700);
  const reauth = page.getByRole('dialog', { name: 'Confirm your password' });
  const approved = page.getByText('Approved — ready to execute');
  await expect(reauth.or(approved).first()).toBeVisible({ timeout: 20_000 }); // policy may ask for the password
  if (await reauth.isVisible()) {
    await reauth.getByRole('textbox', { name: 'Password' }).fill(reauthPassword());
    await reauth.getByRole('button', { name: 'Confirm' }).click();
  }
  await expect(page.getByText('Approved — ready to execute')).toBeVisible({ timeout: 20_000 });
  await hold(page, mcard.getByRole('button', { name: /Hold to execute/ }), 1700);
  await expect(page.getByText('Action executed')).toBeVisible({ timeout: 20_000 });

  // audit entry for the execution
  await page.goto('/admin/audit');
  await page.getByRole('textbox', { name: 'Resource' }).fill(`action_request:${actionId}`); // exact match, like the API
  await expect(page.getByRole('table', { name: 'Audit events' }).getByRole('row').filter({ hasText: /execute/i }).first()).toBeVisible({ timeout: 20_000 });

  // the real API used to trigger React duplicate-key errors in the workbench/findings; none may appear
  expect(consoleErrors.filter((e) => /same key|unique "key"/i.test(e))).toEqual([]);
});

test('AI models against the real API: fake key, test, pick model, enable hosted, save (then restored)', async ({ page }) => {
  // Snapshot the tenant's AI settings so the test leaves the shared stack as it found it, and restore them in `finally`.
  await signIn(page, 'admin');
  const H = { Authorization: bearer(await page.evaluate(() => localStorage.getItem('tp_token') ?? '')) };
  const before = (await api<Record<string, unknown> & { version: number }>(page, 'GET', '/v1/ai/settings', undefined, H)).data!;
  const restore = async () => {
    const cur = (await api<{ version: number }>(page, 'GET', '/v1/ai/settings', undefined, H)).data!;
    const { tenant_id: _t, version: _v, updated_by: _u, updated_at: _a, ...body } = before;
    void _t; void _v; void _u; void _a;
    await api(page, 'PUT', '/v1/ai/settings', body, { ...H, 'If-Match': String(cur.version) });
    const re = await api<{ reauth_token?: string }>(page, 'POST', '/v1/auth/reauth', { password: reauthPassword() }, H);
    const token = re.data?.reauth_token;
    if (token) await api(page, 'POST', '/v1/ai/providers/anthropic/key/remove', { reason: 'e2e cleanup: remove fake key' }, { ...H, 'X-Reauth-Token': token });
  };
  try {
    await page.goto('/admin/ai');
    const card = page.getByRole('listitem', { name: /Claude.* provider/ });
    await card.getByRole('button', { name: /(Set|Replace) .* key/ }).click();
    const dlg = page.getByRole('dialog', { name: /API key/ });
    await dlg.getByLabel('API key').fill('sk-ant-e2e-fake-key-000000000000');
    await dlg.getByRole('button', { name: 'Save key' }).click();
    const reauth = page.getByRole('dialog', { name: 'Confirm your password' });
    await reauth.getByRole('textbox', { name: 'Password' }).fill(reauthPassword());
    await reauth.getByRole('button', { name: 'Confirm' }).click();
    await expect(card.getByText('•••• 0000')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'AI models' })).toBeVisible(); // still signed in after the re-auth round trip
    // No real call can succeed with a fake key: expect auth_failed or unreachable.
    await card.getByRole('button', { name: /Test connection to .*Claude/ }).click();
    await expect(card.getByText(/^(Auth failed|Unreachable|Rate limited)$/)).toBeVisible({ timeout: 20_000 });
    const inv = page.getByRole('group', { name: 'Investigation model' });
    await inv.getByLabel('Provider', { exact: true }).selectOption('anthropic');
    await expect(inv.getByLabel('Model', { exact: true })).not.toHaveValue('');
    await page.getByRole('switch', { name: 'Allow hosted models' }).click();
    await page.getByRole('button', { name: 'Save settings' }).click();
    await expect(page.getByText('AI settings saved')).toBeVisible();
  } finally {
    await restore();
  }
});

test('every screen renders against the real API with no console errors or error states', async ({ page }) => {
  const errors: string[] = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(`${page.url()} :: ${m.text()}`));
  page.on('pageerror', (e) => errors.push(`${page.url()} :: ${e.message}`));
  await signIn(page, 'admin'); // sees every screen incl. Agent safety
  const paths = ['/', '/alerts', '/incidents', '/pages', '/review', '/investigations', '/graph', '/cases', '/hunting', '/intel', '/intel?tab=iocs', '/intel?tab=techniques', '/intel?tab=assets', '/intel?tab=vulnerabilities', '/reports', '/reports?tab=reports', '/reports?tab=schedules', '/automation', '/decoys', '/identities', '/integrations', '/admin/audit', '/admin/ai', '/admin/agent-safety'];
  for (const p of paths) {
    await page.goto(p);
    await settle(page); // pages poll, so networkidle never settles
    await expect(page.locator('main [role="alert"]').filter({ hasText: /Something went wrong|Not found/ }), `error state on ${p}`).toHaveCount(0);
  }
  // first detail page of each kind
  for (const [list, re] of [['/incidents', /^\/incidents\/.+/], ['/identities', /^\/identities\/.+/], ['/cases', /^\/cases\/.+/], ['/investigations', /^\/investigations\/.+/]] as const) {
    await page.goto(list);
    await settle(page); // pages poll, so networkidle never settles
    const href = await page.locator('main a[href]').evaluateAll((as, src) => as.map((a) => a.getAttribute('href') ?? '').find((h) => new RegExp(src).test(h)), re.source);
    if (!href) continue;
    await page.goto(href);
    await settle(page); // pages poll, so networkidle never settles
    await expect(page.locator('main [role="alert"]').filter({ hasText: /Something went wrong|Not found/ }), `error state on ${href}`).toHaveCount(0);
  }
  expect(errors.filter((e) => !/Failed to load resource: the server responded with a status of 40[34]/.test(e))).toEqual([]);
});

test('Phase 2 pages load against the real API without errors', async ({ page }) => {
  const consoleErrors: string[] = [];
  page.on('console', (m) => m.type() === 'error' && consoleErrors.push(m.text()));
  await signIn(page, 'responder');
  await page.goto('/hunting');
  await page.getByRole('radio', { name: '7d' }).click();
  await page.getByRole('button', { name: 'Run hunt' }).click();
  await expect(page.locator('#results').getByText('Live run')).toBeVisible({ timeout: 20_000 });
  await page.goto('/intel?tab=lookup&ioc=198.51.100.23');
  await expect(page.locator('#lookup-result').getByText('Known malicious')).toBeVisible({ timeout: 20_000 });
  await page.goto('/intel?tab=techniques');
  await expect(page.getByRole('list', { name: 'ATT&CK matrix by tactic' })).toBeVisible();
  await page.goto('/reports');
  await expect(page.getByText('Time to triage p50 / p90')).toBeVisible({ timeout: 20_000 });
  // generate (202 + polling), then view: every [metrics.*] chip must resolve (narrator_facts)
  await page.getByRole('button', { name: 'Generate report' }).click();
  await page.getByRole('dialog', { name: 'Generate a report' }).getByRole('button', { name: 'Generate' }).click();
  await expect(page.locator('#ai-summary')).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText('Content hash (sha256)')).toBeVisible();
  await expect(page.locator('#ai-summary').getByRole('button', { name: /^Citation: metrics\./ }).first()).toBeVisible();
  await expect(page.getByText('unresolved citation')).toHaveCount(0);
  expect(consoleErrors.filter((e) => /same key|unique "key"|Uncaught/i.test(e))).toEqual([]);
});
