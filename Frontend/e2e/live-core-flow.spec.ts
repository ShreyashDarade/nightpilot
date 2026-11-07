import { randomUUID } from 'node:crypto';
import { expect, request as pwRequest, test, type Page } from '@playwright/test';

/**
 * M3: the core flow against the REAL API (no mocks). Skipped unless E2E_REAL_API=1.
 *
 *   # API on :8000; a web build with VITE_USE_MOCKS=false on some port:
 *   VITE_USE_MOCKS=false VITE_API_URL= npx vite --port 5181      # empty URL = same-origin /v1 proxy (vite.config)
 *   E2E_REAL_API=1 E2E_BASE_URL=http://localhost:5181 npx playwright test e2e/live-core-flow.spec.ts
 *
 * Repeatable without a reseed: before the core flow, the spec ingests its OWN Wazuh-shaped PowerShell -> LSASS chain
 * (POST /v1/ingest/events as the SOC manager, who holds ingest:write) on a host, user and agent that are unique to this
 * run, so the alert fingerprint is new every time. The deterministic investigation scores that chain true-positive
 * (credential access plus a high rule level) and proposes isolate_host on the run's own host.
 */
const REAL = process.env.E2E_REAL_API === '1';
const API = (process.env.E2E_API_URL ?? 'http://127.0.0.1:8000').replace(/\/$/, '');
test.skip(!REAL, 'set E2E_REAL_API=1 (and E2E_BASE_URL to a VITE_USE_MOCKS=false build) to run against the real API');
test.setTimeout(240_000);
// Trace capture hangs context teardown after the workbench's streamed (SSE) responses; verified 2026-10-28:
// the same test passes with tracing off. Failures still produce the error-context snapshot.
test.use({ trace: 'off' });

interface AlertRow { id: string; title: string; status: string; case_id: string | null; primary_entity: { kind: string; value: string } | null; attack_techniques: string[] }
interface OwnAlert { alert: AlertRow; host: string; user: string }

/** Ingests a fresh two-event chain on a unique host and returns the credential-dumping alert it creates. */
async function ingestOwnAlert(): Promise<OwnAlert> {
  const ctx = await pwRequest.newContext();
  try {
    const u = randomUUID().replace(/-/g, '').slice(0, 10);
    const host = `e2e-ws-${u}`;
    const user = `e2e.user.${u}`;
    const ip = `10.77.${parseInt(u.slice(0, 2), 16)}.${parseInt(u.slice(2, 4), 16)}`;
    const ts = (minAgo: number) => new Date(Date.now() - minAgo * 60_000).toISOString().replace('Z', '+0000');
    const event = (n: number, minAgo: number, level: number, ruleId: string, description: string, mitre: string, groups: string[], log: string) => ({
      timestamp: ts(minAgo),
      rule: { level, description, id: ruleId, groups, firedtimes: 1, mitre: { id: [mitre], tactic: [], technique: [] } },
      agent: { id: u.slice(0, 3), name: host, ip },
      manager: { name: 'wazuh-e2e' },
      id: `${Date.now()}.e2e-${u}-${n}`,
      decoder: { name: 'windows_eventchannel' },
      location: 'EventChannel',
      full_log: log,
      data: { srcuser: user, dstuser: user, win: { eventdata: { image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', targetUserName: user } } },
    });
    const events = [
      event(1, 6, 12, '92057', 'Powershell process spawned with encoded command', 'T1059.001', ['windows', 'powershell'], `powershell.exe -nop -w hidden -enc SQBFAFgA run by ${user} on ${host}`),
      event(2, 3, 13, '92900', 'LSASS process memory accessed (possible credential dumping)', 'T1003.001', ['windows', 'credential_access'], `Process accessed lsass.exe memory on ${host} as ${user}`),
    ];
    const login = await ctx.post(`${API}/v1/auth/login`, { data: { email: 'manager@acme.test', password: 'demo1234' } });
    expect(login.ok(), await login.text()).toBeTruthy();
    const headers = { Authorization: `Bearer ${(await login.json()).data.token as string}` };
    const ing = await ctx.post(`${API}/v1/ingest/events`, { headers: { ...headers, 'Idempotency-Key': randomUUID() }, data: { source: 'wazuh', events } });
    expect(ing.ok(), await ing.text()).toBeTruthy();
    const accepted = (await ing.json()).data as { accepted: number; duplicates: number; rejected: unknown[] };
    expect(accepted, JSON.stringify(accepted)).toMatchObject({ accepted: 2, duplicates: 0, rejected: [] });
    // Ingest scores and correlates synchronously; poll briefly anyway in case the pipeline goes async.
    let alert: AlertRow | undefined;
    for (let i = 0; i < 20 && !alert; i++) {
      const rows = (await (await ctx.get(`${API}/v1/alerts`, { headers, params: { q: host, limit: 200 } })).json()).data as AlertRow[];
      alert = rows.find((a) => a.attack_techniques.some((t) => t.startsWith('T1003')) && JSON.stringify(a).includes(host));
      if (!alert) await new Promise((r) => setTimeout(r, 500));
    }
    expect(alert, `no alert appeared for ${host}`).toBeTruthy();
    return { alert: alert!, host, user };
  } finally {
    await ctx.dispose();
  }
}

let own: OwnAlert;
test.beforeAll(async () => {
  if (!REAL) return;
  own = await ingestOwnAlert();
});

async function signIn(page: Page, email: string) {
  await page.goto('/login');
  await page.getByLabel('Email').fill(email);
  await page.locator('input[type="password"]').fill('demo1234');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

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
  await signIn(page, 'l2@acme.test');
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
  await signIn(page, 'manager@acme.test');
  await page.goto('/automation');
  const mcard = page.locator('article').filter({ hasText: actionId }).first();
  await mcard.getByLabel(/Decision rationale/).fill('E2E: verified findings, host isolation is proportionate.');
  await hold(page, mcard.getByRole('button', { name: /Hold to approve/ }), 1700);
  const reauth = page.getByRole('dialog', { name: 'Confirm your password' });
  const approved = page.getByText('Approved — ready to execute');
  await expect(reauth.or(approved).first()).toBeVisible({ timeout: 20_000 }); // policy may ask for the password
  if (await reauth.isVisible()) {
    await reauth.getByRole('textbox', { name: 'Password' }).fill('demo1234');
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
  // Snapshot the tenant's AI settings so the test leaves the shared dev DB as it found it. Uses its own request
  // context: the `request` fixture is disposed when a test times out, which would skip the cleanup.
  const request = await pwRequest.newContext();
  const login = await request.post(`${API}/v1/auth/login`, { data: { email: 'admin@northstar.test', password: 'demo1234' } });
  const H = { Authorization: `Bearer ${(await login.json()).data.token as string}` };
  const before = (await (await request.get(`${API}/v1/ai/settings`, { headers: H })).json()).data as Record<string, unknown> & { version: number };
  const restore = async () => {
    const cur = (await (await request.get(`${API}/v1/ai/settings`, { headers: H })).json()).data as { version: number };
    const { tenant_id: _t, version: _v, updated_by: _u, updated_at: _a, ...body } = before;
    void _t; void _v; void _u; void _a;
    await request.put(`${API}/v1/ai/settings`, { headers: { ...H, 'If-Match': String(cur.version) }, data: body });
    const re = await request.post(`${API}/v1/auth/reauth`, { headers: H, data: { password: 'demo1234' } });
    const token = (await re.json()).data?.reauth_token as string | undefined;
    if (token) await request.post(`${API}/v1/ai/providers/anthropic/key/remove`, { headers: { ...H, 'X-Reauth-Token': token, 'Idempotency-Key': crypto.randomUUID() }, data: { reason: 'e2e cleanup: remove fake key' } });
  };
  try {
    await signIn(page, 'admin@northstar.test');
    await page.goto('/admin/ai');
    const card = page.getByRole('listitem', { name: /Claude.* provider/ });
    await card.getByRole('button', { name: /(Set|Replace) .* key/ }).click();
    const dlg = page.getByRole('dialog', { name: /API key/ });
    await dlg.getByLabel('API key').fill('sk-ant-e2e-fake-key-000000000000');
    await dlg.getByRole('button', { name: 'Save key' }).click();
    const reauth = page.getByRole('dialog', { name: 'Confirm your password' });
    await reauth.getByRole('textbox', { name: 'Password' }).fill('demo1234');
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
    await request.dispose();
  }
});

test('every screen renders against the real API with no console errors or error states', async ({ page }) => {
  const errors: string[] = [];
  page.on('console', (m) => m.type() === 'error' && errors.push(`${page.url()} :: ${m.text()}`));
  page.on('pageerror', (e) => errors.push(`${page.url()} :: ${e.message}`));
  await signIn(page, 'admin@northstar.test'); // platform operator sees every screen incl. Agent safety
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
  await signIn(page, 'l2@acme.test');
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
