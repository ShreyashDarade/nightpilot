import { expect, test, type Page } from '@playwright/test';
import { BASE_URL, api, bearer, reauthPassword, requireLiveStack, signIn } from './support/live';
import { ingestOwnAlert, type OwnAlert } from './support/ingest';

/**
 * The core flow on the live stack (real API, real database, real AI plane): an analyst investigates an alert, escalates and
 * proposes host isolation; a manager approves and executes under separation of duties; the audit log shows it. Also: the AI
 * provider key write-only check, every screen renders without console errors, and the Phase 2 screens (hunting, intel, reports).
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

/** Lets queries resolve: most screens poll, so 'networkidle' never fires. Waits until the page has no loading skeleton left (up to 30 s: a slow API is not a failure), then one short render. */
const settle = async (page: Page) => {
  await page.locator('main').waitFor();
  await expect(page.locator('main .skeleton'), 'the page is still loading').toHaveCount(0, { timeout: 30_000 });
  await page.waitForTimeout(300);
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
  // What happens next depends on the REAL response connector of this tenant. There is no simulator: with a Wazuh active-response (or signed
  // webhook) connector the action is sent and the console says so; with none, the API refuses with CONNECTOR_UNAVAILABLE and the console must say that.
  const outcome = page.getByText(/Action executed|Action sent|Action failed|Execution blocked/).first();
  await expect(outcome).toBeVisible({ timeout: 20_000 });
  const blocked = (await outcome.innerText()).includes('Execution blocked');
  if (blocked) {
    // The API refuses honestly and says why. Each of these is a real answer of the real executor (Backend response/action_bridge.py, wazuh_runtime.py):
    // no connector, a paused one, or a Wazuh manager that cannot act on this run's invented host (no matching or no active agent). "The action remains approved" is on all of them.
    const reason = page.getByText(/no active response connector is configured|response connector is paused|the action remains approved|no matching Wazuh agent|Wazuh agent is not active|Wazuh manager/i).first();
    await expect(reason).toBeVisible();
    const said = (await reason.innerText()).replace(/\s+/g, ' ').slice(0, 300);
    test.info().annotations.push({ type: 'unverified', description: `a real isolation needs a real Wazuh agent on the proposed host: the host in this run is invented, so the executor refused (API said: "${said}") and the console showed it. The approval and the refused attempt are what is verified.` });
  }

  // audit: the approval is always recorded; an execution (or the refused attempt) too when the API audits it
  await page.goto('/admin/audit');
  await page.getByRole('textbox', { name: 'Resource' }).fill(`action_request:${actionId}`); // exact match, like the API
  await expect(page.getByRole('table', { name: 'Audit events' }).getByRole('row').filter({ hasText: blocked ? /approv/i : /execut/i }).first()).toBeVisible({ timeout: 20_000 });

  // the real API used to trigger React duplicate-key errors in the workbench/findings; none may appear
  expect(consoleErrors.filter((e) => /same key|unique "key"/i.test(e))).toEqual([]);
});

test('AI models against the real API: a provider key is stored write-only, never shown back, and never sent to the provider', async ({ page }) => {
  // The value below is NOT a provider credential and is never meant to be one. It exists to prove the console and API hold a
  // key write-only: shown as its last four characters only, never echoed by the page or any API response. Nothing in this test
  // contacts the provider: there is no "Test connection" click, no hosted provider or model is selected, and no AI run is started.
  // Everything that needs a REAL key (test connection, a hosted model choice that is then used) is Unverified - needs account.
  const KEY = 'e2e-write-only-check-not-a-real-key-0000';
  await signIn(page, 'admin');
  const H = { Authorization: bearer(await page.evaluate(() => localStorage.getItem('tp_token') ?? '')) };
  type Provider = { id: string; key_configured: boolean; key_last4?: string | null; last_tested_at?: string | null };
  const providers = async () => (await api<Provider[]>(page, 'GET', '/v1/ai/providers', undefined, H)).data ?? [];
  const before = (await providers()).find((p) => p.id === 'anthropic');
  test.skip(!before, 'no anthropic provider in this stack');
  test.skip(before!.key_configured, 'a real key is already stored for this provider: this test does not touch it');
  const cleanup = async () => {
    const re = await api<{ reauth_token?: string }>(page, 'POST', '/v1/auth/reauth', { password: reauthPassword() }, H);
    const token = re.data?.reauth_token;
    if (token) await api(page, 'POST', '/v1/ai/providers/anthropic/key/remove', { reason: 'e2e cleanup: remove the write-only check value' }, { ...H, 'X-Reauth-Token': token });
  };
  try {
    await page.goto('/admin/ai');
    const card = page.getByRole('listitem', { name: /Claude.* provider/ });
    await card.getByRole('button', { name: /(Set|Replace) .* key/ }).click();
    const dlg = page.getByRole('dialog', { name: /API key/ });
    await dlg.getByLabel('API key').fill(KEY);
    await dlg.getByRole('button', { name: 'Save key' }).click();
    const reauth = page.getByRole('dialog', { name: 'Confirm your password' });
    await reauth.getByRole('textbox', { name: 'Password' }).fill(reauthPassword());
    await reauth.getByRole('button', { name: 'Confirm' }).click();
    await expect(card.getByText('•••• 0000')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'AI models' })).toBeVisible(); // still signed in after the re-auth round trip

    // Write-only: not in the page, not in any API response that describes providers or settings.
    await expect(page.locator('body')).not.toContainText(KEY);
    expect(JSON.stringify(await providers())).not.toContain(KEY);
    expect(JSON.stringify((await api(page, 'GET', '/v1/ai/settings', undefined, H)).data)).not.toContain(KEY);
    const after = (await providers()).find((p) => p.id === 'anthropic')!;
    expect(after.key_configured).toBe(true);
    expect(after.key_last4).toBe('0000');
    // Not contacted: storing a key does not test it, and this test never asked for a test.
    expect(after.last_tested_at ?? null).toBe(before!.last_tested_at ?? null);
    test.info().annotations.push({ type: 'unverified', description: 'test connection, hosted model choice and use of a hosted provider need a real provider key (Unverified - needs account); this test never sends the value anywhere' });
  } finally {
    await cleanup();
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
    if (!href) { test.info().annotations.push({ type: 'unverified', description: `${list} offered no link to a detail page, so the detail page was not opened` }); continue; }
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
  // Real intelligence: CVE-2021-44228 (Log4Shell) is in the CISA Known Exploited Vulnerabilities catalogue the stack loads, so the verdict is
  // "Known malicious" with the CISA source cited. 198.51.100.23 is a documentation-range address (RFC 5737): no feed knows it, so "No intel".
  await page.goto('/intel?tab=lookup&ioc=CVE-2021-44228');
  await expect(page.locator('#lookup-result').getByText('Known malicious')).toBeVisible({ timeout: 20_000 });
  await expect(page.locator('#lookup-result').getByText(/cisa-kev|Known Exploited Vulnerabilit/i).first()).toBeVisible();
  await page.goto('/intel?tab=lookup&ioc=198.51.100.23');
  await expect(page.locator('#lookup-result').getByText('No intel')).toBeVisible({ timeout: 20_000 });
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
