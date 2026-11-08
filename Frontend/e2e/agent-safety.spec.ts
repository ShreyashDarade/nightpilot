import { expect, test } from '@playwright/test';
import { as, api, confirmReauthIfAsked, goTo, requireLiveStack, signIn, skipIfMissing } from './support/live';

/**
 * "AI agent safety" (/protection/agents) against the LIVE stack: real sign-ins, real UI actions, and an API check of the state
 * after each step. Nothing is faked or intercepted. No expected finding is invented: only what the API itself returns is checked.
 */
requireLiveStack();
test.setTimeout(300_000);
test.use({ trace: 'off' });

interface Guardrail { id: string; title: string; status: 'enforced' | 'off'; evidence: string }
interface CollectorSource { name: string; state: string }
interface Collector { status: 'never_seen' | 'connected' | 'stale'; delivery: string | null; last_event_at: string | null; sources: CollectorSource[] }
interface Safety { guardrails: Guardrail[]; agents: unknown[]; findings_7d: number; collector?: Collector }
interface Agent { id: string; name: string; kind: string; allowed_actions: string[]; allowed_egress: string[]; decoy_count: number; disabled: boolean }

test('AI agent safety: an analyst sees every guardrail and every agent the API returns, and no admin button', async ({ page }) => {
  await signIn(page, 'analyst');
  const safety = await api<Safety>(page, 'GET', '/v1/protection/ai-agent-safety');
  skipIfMissing(safety, 'GET /v1/protection/ai-agent-safety');
  expect(safety.status, JSON.stringify(safety.error)).toBe(200);
  const agents = await api<Agent[]>(page, 'GET', '/v1/agents');
  skipIfMissing(agents, 'GET /v1/agents');
  expect(agents.status, JSON.stringify(agents.error)).toBe(200);
  // the list may arrive as {items: [...]} inside data or directly as an array
  const list = (Array.isArray(agents.data) ? agents.data : ((agents.data as unknown as { items?: Agent[] } | null)?.items ?? [])) as Agent[];

  await goTo(page, '/protection/agents', /AI agent safety/);

  // every guardrail: its title, and the same Enforced / Off wording (a word, not only a colour), with the API's evidence text
  const guardrails = page.getByRole('list', { name: 'AI guardrails' });
  for (const g of safety.data!.guardrails) {
    const row = guardrails.locator(`li[data-guardrail-id="${g.id}"]`);
    await expect(row).toBeVisible();
    await expect(row).toContainText(g.title);
    await expect(row).toContainText(g.status === 'enforced' ? 'Enforced' : 'Off');
    await expect(row).toContainText(g.evidence);
  }
  await expect(guardrails.locator('li[data-guardrail-id]')).toHaveCount(safety.data!.guardrails.length);

  // the collector panel says what the API says about the agent-telemetry collector, and never shows an unknown or silent collector as healthy
  const collector = safety.data!.collector;
  if (!collector) {
    test.info().annotations.push({ type: 'unverified', description: 'GET /v1/protection/ai-agent-safety returned no collector block on this stack (older API image), so the collector panel was not compared with it' });
  } else {
    const panel = page.getByTestId('collector-status');
    await expect(panel).toBeVisible();
    await expect(panel).toHaveAttribute('data-collector-status', collector.status);
    await expect(panel).toContainText('only see agent actions that a collector delivers');
    if (collector.status === 'never_seen') await expect(panel).toContainText('No collector connected');
    if (collector.status === 'stale') await expect(panel).toContainText('Went quiet');
    if (collector.status === 'connected' && collector.delivery === 'ok' && !collector.sources.some((x) => x.state === 'error')) await expect(panel).toContainText('Connected');
    if (collector.delivery === 'auth_failed' || collector.delivery === 'forbidden') await expect(panel).toContainText('Rejected');
    if (collector.status !== 'never_seen') {
      await expect(page.getByTestId('collector-last-event')).toContainText(collector.last_event_at ? /\S/ : 'None yet');
      const sources = panel.getByRole('list', { name: 'Collector sources' });
      for (const x of collector.sources) await expect(sources.locator(`li[data-source="${x.name}"]`)).toContainText(x.name === 'docker' ? 'Docker events' : x.name === 'egress_gateway' ? 'Outbound connections (egress gateway log)' : x.name);
    }
  }

  // the agents table lists exactly the agents of the API
  if (list.length === 0) {
    await expect(page.getByTestId('no-agents-note')).toContainText('No AI agent is registered.');
  } else {
    const table = page.getByRole('table', { name: 'AI agent identities' });
    await expect(table.locator('tr[data-agent-id]')).toHaveCount(list.length);
    for (const a of list) await expect(table.locator(`tr[data-agent-id="${a.id}"]`)).toContainText(a.name);
  }

  // an analyst has no admin actions
  await expect(page.getByRole('button', { name: 'Register agent' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^(Disable|Enable) / })).toHaveCount(0);
});

test('AI agent safety: an admin registers an agent, disables it with a reason, and enables it again', async ({ page }) => {
  const name = `e2e-agent-${Date.now()}`;
  await signIn(page, 'admin');
  const probe = await api(page, 'GET', '/v1/agents');
  skipIfMissing(probe, 'GET /v1/agents');
  expect(probe.status, JSON.stringify(probe.error)).toBe(200);

  const find = async () => {
    const r = await api<Agent[]>(page, 'GET', '/v1/agents');
    const items = (Array.isArray(r.data) ? r.data : ((r.data as unknown as { items?: Agent[] } | null)?.items ?? [])) as Agent[];
    return items.find((a) => a.name === name);
  };

  try {
    await goTo(page, '/protection/agents', /AI agent safety/);
    const table = page.getByRole('table', { name: 'AI agent identities' });

    // register
    await page.getByRole('button', { name: 'Register agent' }).first().click();
    const reg = page.getByRole('dialog', { name: 'Register an AI agent' });
    await reg.getByLabel('Name', { exact: true }).fill(name);
    await reg.getByLabel('Kind').selectOption('external');
    await reg.getByLabel('Allowed actions').fill('read_alerts');
    await reg.getByLabel('Allowed network destinations').fill('example.org');
    await expect(reg.getByLabel('Plant decoy credentials for this agent')).toBeChecked();
    const posted = page.waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === '/v1/agents');
    await reg.getByRole('button', { name: 'Register agent' }).click();
    await confirmReauthIfAsked(page);
    const resp = await posted;
    expect(resp.status()).toBe(201);
    const body = (await resp.json()) as { data?: { decoy_markers?: { id: string; kind: string; marker: string }[] }; decoy_markers?: { id: string; kind: string; marker: string }[] };
    const apiMarkers = body.data?.decoy_markers ?? body.decoy_markers ?? [];
    await expect(reg).toHaveCount(0, { timeout: 30_000 });

    // the planted decoy markers are shown once, in their own dialog, until the user closes it
    const markers = page.getByRole('dialog', { name: 'Decoy credentials planted' });
    if (apiMarkers.length > 0) {
      await expect(markers).toBeVisible({ timeout: 30_000 });
      await expect(markers.getByTestId('decoy-shown-once')).toContainText('Shown once. Store these now: they cannot be shown again.');
      const fields = markers.getByTestId('decoy-marker');
      await expect(fields).toHaveCount(apiMarkers.length);
      for (const [i, m] of apiMarkers.entries()) await expect(fields.nth(i)).toHaveValue(m.marker);
      await expect(markers.getByRole('button', { name: /^Copy / }).first()).toBeVisible();
      await page.keyboard.press('Escape'); // a one-time secret must not be lost by a stray Escape: the dialog stays open until its own button is used
      await expect(markers).toBeVisible();
      await markers.getByRole('button', { name: 'I have stored them' }).click();
      await expect(markers).toHaveCount(0);
      // after closing, no marker value is anywhere in the page
      const html = await page.content();
      for (const m of apiMarkers) expect(html.includes(m.marker), `marker ${m.id} is gone from the page`).toBe(false);
    } else {
      test.info().annotations.push({ type: 'unverified', description: 'POST /v1/agents returned no decoy_markers: the shown-once dialog was not exercised' });
      await expect(markers).toHaveCount(0);
    }

    const row = table.locator('tr[data-agent-id]', { hasText: name });
    await expect(row).toBeVisible({ timeout: 30_000 });
    await expect(row).toContainText('read_alerts');
    await expect(row).toContainText('example.org');
    const created = await find();
    expect(created, 'the agent is in GET /v1/agents').toBeTruthy();
    expect(created!.kind).toBe('external');
    expect(created!.allowed_actions).toEqual(['read_alerts']);
    expect(created!.allowed_egress).toEqual(['example.org']);
    expect(created!.decoy_count).toBeGreaterThan(0);
    // the marker values are never returned by the list again
    const listText = JSON.stringify((await api(page, 'GET', '/v1/agents')).data);
    expect(listText).not.toContain('decoy_markers');
    for (const m of apiMarkers) expect(listText.includes(m.marker)).toBe(false);
    expect(created!.disabled).toBe(false);

    // disable: a reason of at least 10 characters is required
    await row.getByRole('button', { name: `Disable ${name}` }).click();
    const dis = page.getByRole('dialog', { name: 'Disable this agent?' });
    await dis.getByLabel('Reason').fill('too short');
    await dis.getByRole('button', { name: 'Disable agent' }).click();
    await expect(dis.getByText(/at least 10 characters/).first()).toBeVisible();
    expect((await find())!.disabled).toBe(false); // nothing was sent
    await dis.getByLabel('Reason').fill('e2e check: disabling a test agent');
    await dis.getByRole('button', { name: 'Disable agent' }).click();
    await confirmReauthIfAsked(page);
    await expect(dis).toHaveCount(0, { timeout: 30_000 });
    await expect(row.getByText('Disabled', { exact: true })).toBeVisible({ timeout: 30_000 });
    expect((await find())!.disabled).toBe(true);

    // enable again
    await row.getByRole('button', { name: `Enable ${name}` }).click();
    const en = page.getByRole('dialog', { name: 'Enable this agent?' });
    await en.getByLabel('Reason').fill('e2e check: enabling the test agent again');
    await en.getByRole('button', { name: 'Enable agent' }).click();
    await confirmReauthIfAsked(page);
    await expect(en).toHaveCount(0, { timeout: 30_000 });
    await expect(row.getByText('Disabled', { exact: true })).toHaveCount(0, { timeout: 30_000 });
    expect((await find())!.disabled).toBe(false);
  } finally {
    // there is no delete route: leave the test agent disabled
    const left = await find();
    if (left) await (await as(page, 'admin')).patch(`/v1/agents/${left.id}`, { disabled: true, reason: 'e2e cleanup of a test agent' });
  }
});
