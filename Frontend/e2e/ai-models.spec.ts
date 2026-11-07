import { expect, test, type Page } from '@playwright/test';

/** Phase 3 against the mock API: Administration → AI models (src/mocks/ai-models.ts). */
async function login(page: Page, label: RegExp) {
  await page.goto('/login');
  await page.getByRole('button', { name: label }).first().click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

const KEY = 'sk-ant-e2e-0000111122223333XyZ9';

test('admin sets a Claude key, tests it, picks a model, enables hosted and saves', async ({ page }) => {
  await login(page, /Platform admin/);
  await page.goto('/admin/ai');
  const card = page.getByRole('listitem', { name: 'Claude (Anthropic) provider' });
  await expect(card.getByText('Not configured')).toBeVisible();

  // set key: password field, re-auth, then only the last 4 are shown
  await card.getByRole('button', { name: /Set Claude .* key/ }).click();
  const dlg = page.getByRole('dialog', { name: /Set Claude .* API key/ });
  await expect(dlg.getByText(/stored encrypted/)).toBeVisible();
  const field = dlg.getByLabel('API key');
  await expect(field).toHaveAttribute('type', 'password');
  await field.fill(KEY);
  await dlg.getByRole('button', { name: 'Save key' }).click();
  // cleared on submit (the re-auth dialog now covers it, so check the raw input)
  await expect(page.locator('input[name="tp-ai-key-anthropic"]')).toHaveValue('');
  const reauth = page.getByRole('dialog', { name: 'Confirm your password' });
  await reauth.getByRole('textbox', { name: 'Password' }).fill('demo1234');
  await reauth.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByText('Claude (Anthropic) key saved')).toBeVisible();
  await expect(card.getByText('•••• XyZ9')).toBeVisible();
  expect(await page.content()).not.toContain(KEY);

  // test connection
  await card.getByRole('button', { name: /Test connection to Claude/ }).click();
  await expect(page.getByText(/Claude \(Anthropic\): connection OK/)).toBeVisible();
  await expect(card.getByText('OK', { exact: true })).toBeVisible();

  // pick a model for investigation (live-listed now that a key is set)
  const inv = page.getByRole('group', { name: 'Investigation model' });
  await inv.getByLabel('Provider', { exact: true }).selectOption('anthropic');
  // cheap by default: the API's recommended model is the cheapest capable one, and the list is cheapest-first
  await expect(inv.getByLabel('Model', { exact: true })).toHaveValue('claude-haiku-5-5');
  const opts = await inv.getByLabel('Model', { exact: true }).locator('option').allTextContents();
  expect(opts[0]).toMatch(/^Claude Haiku 5\.5/);
  expect(opts.filter((o) => /higher cost/.test(o)).length).toBeGreaterThan(0);
  expect(opts.find((o) => o.startsWith('Claude Haiku'))).not.toMatch(/higher cost/);
  await inv.getByLabel('Model', { exact: true }).selectOption('claude-opus-5-5');
  await expect(inv.getByLabel('Selected model details')).toContainText('higher cost · $4.00 in / $20.00 out per Mtok');
  await inv.getByLabel('Model', { exact: true }).selectOption('claude-haiku-5-5');
  await expect(inv.getByLabel('Selected model details')).toContainText('Live from provider');
  await expect(inv.getByLabel('Selected model details')).toContainText('recommended');

  // a model with an unknown price shows "unmetered"
  const rank = page.getByRole('group', { name: 'Hunt ranking model' });
  await rank.getByLabel('Provider', { exact: true }).selectOption('openai');
  await expect(rank.getByText(/No key for OpenAI/)).toBeVisible();
  await expect(rank.getByLabel('Selected model details')).toContainText('unmetered · capped by max output tokens');

  // enable hosted, save with If-Match, and see the cost-cap warning for the unmetered model
  await page.getByRole('switch', { name: 'Allow hosted models' }).click();
  await expect(page.getByText(/send redacted alert context to that provider/)).toBeVisible();
  await page.getByRole('button', { name: 'Save settings' }).click();
  await expect(page.getByText('AI settings saved')).toBeVisible();
  await expect(page.getByText(/cost cap not enforceable for gpt-6-luna/)).toBeVisible();
  await expect(page.getByText('All changes saved.')).toBeVisible();

  // a new investigation now records Claude
  await page.goto('/alerts/al_chain_3');
  await page.getByRole('button', { name: /Start AI investigation/ }).click();
  await expect(page.getByRole('region', { name: 'Investigation execution graph' })).toBeVisible();
  await expect(page.getByLabel('Model: Claude · claude-haiku-5-5')).toBeVisible();
});

test('a stale settings version gets a clear "settings changed, reload" state', async ({ page }) => {
  await login(page, /Platform admin/);
  await page.goto('/admin/ai');
  await expect(page.getByRole('switch', { name: 'Allow hosted models' })).toBeVisible();
  // start editing, then someone else saves first (a direct PUT from this page shares its mock state)
  await page.getByRole('switch', { name: 'Redact before sending to hosted models' }).click();
  const status = await page.evaluate(async () => {
    const h = { Authorization: `Bearer ${localStorage.getItem('tp_token')}`, 'Content-Type': 'application/json' };
    const cur = (await (await fetch('/v1/ai/settings', { headers: h })).json()).data;
    const { tenant_id: _t, version, updated_by: _u, updated_at: _a, ...body } = cur;
    void _t; void _u; void _a;
    const r = await fetch('/v1/ai/settings', { method: 'PUT', headers: { ...h, 'If-Match': String(version) }, body: JSON.stringify({ ...body, max_cost_per_run_usd: 1 }) });
    return r.status;
  });
  expect(status).toBe(200);
  await page.getByRole('button', { name: 'Save settings' }).click();
  await expect(page.getByText(/Settings changed, reload/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Save settings' })).toBeDisabled();
  await page.getByRole('button', { name: 'Reload settings' }).click();
  await expect(page.getByText(/Settings changed, reload/)).toHaveCount(0);
  await expect(page.getByLabel('Max cost per run (USD, 0–20)')).toHaveValue('1');
});

test('soc_manager sees AI models read-only and can test; L2 does not see the page', async ({ page }) => {
  await login(page, /SOC Manager/);
  await page.goto('/admin/ai');
  await expect(page.getByText(/Read-only for your role/)).toBeVisible();
  await expect(page.getByRole('button', { name: /Test connection to Deterministic/ })).toBeEnabled();
  await expect(page.getByRole('button', { name: /Set .* key/ })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Save settings' })).toHaveCount(0);
  await page.evaluate(() => localStorage.clear());

  await login(page, /Responder L2/);
  await expect(page.getByRole('complementary', { name: 'Primary' }).getByRole('link', { name: /AI models/ })).toHaveCount(0);
  await page.goto('/admin/ai');
  await expect(page.getByText('AI model settings are restricted')).toBeVisible();
});
