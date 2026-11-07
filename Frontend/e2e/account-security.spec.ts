import { expect, test, type Page } from '@playwright/test';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { api, goTo, requireLiveStack, signIn, signOut } from './support/live';

/**
 * "Your sessions", the admin security posture and the knowledge documents screen, against the LIVE stack: real sign-ins, real
 * UI actions, and an API check of the resulting state after each step. Nothing is faked or intercepted.
 *
 * Isolation: the session tests sign in as the SAME real scan account in several browser contexts and then end those sessions. They
 * use the account of the tenant the rest of the suite is NOT using (a when E2E_TENANT is b, b otherwise), so ending sessions here
 * cannot invalidate a token another spec cached for its own account.
 */
requireLiveStack();
test.setTimeout(300_000);
test.use({ trace: 'off' });

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const OTHER_TENANT = (process.env.E2E_TENANT ?? 'a') === 'a' ? 'b' : 'a';
const unverified = (description: string) => test.info().annotations.push({ type: 'unverified', description });

interface SessionInfo { id: string; method: string; ip: string | null; user_agent: string | null; current: boolean }
const mySessions = async (page: Page) => api<SessionInfo[]>(page, 'GET', '/v1/me/sessions');
const currentId = async (page: Page) => {
  const r = await mySessions(page);
  expect(r.status, JSON.stringify(r.error)).toBe(200);
  const cur = (r.data ?? []).filter((s) => s.current);
  expect(cur, 'exactly one session is marked current').toHaveLength(1);
  return cur[0]!.id;
};

test('your sessions: list, sign out another device, sign out everywhere else (two browser contexts, one account)', async ({ browser }) => {
  const ctxOpts = { ignoreHTTPSErrors: true, baseURL: process.env.E2E_BASE_URL };
  const ctxA = await browser.newContext(ctxOpts);
  const ctxB = await browser.newContext(ctxOpts);
  const ctxC = await browser.newContext(ctxOpts);
  try {
    const a = await ctxA.newPage();
    const b = await ctxB.newPage();
    await signIn(a, 'analyst', OTHER_TENANT);
    await signIn(b, 'analyst', OTHER_TENANT);
    const idA = await currentId(a);
    const idB = await currentId(b);
    expect(idA).not.toBe(idB);

    // 1. The page lists both sessions and marks this one.
    await goTo(a, '/account', /Account/);
    const table = a.getByRole('table', { name: 'Your sessions' });
    await expect(table).toBeVisible();
    const rowA = table.locator(`tr[data-session-id="${idA}"]`);
    const rowB = table.locator(`tr[data-session-id="${idB}"]`);
    await expect(rowA).toBeVisible();
    await expect(rowB).toBeVisible();
    await expect(rowA.getByText('This device')).toBeVisible();
    await expect(rowB.getByText('This device')).toHaveCount(0);
    await expect(table.getByText('This device')).toHaveCount(1);
    // the device column is the parsed browser/OS, and the API's own user agent is what it was parsed from
    const listed = (await mySessions(a)).data ?? [];
    const uaA = listed.find((s) => s.id === idA)?.user_agent ?? null;
    if (uaA) await expect(rowA.getByText(/ on /).first()).toBeVisible();
    else unverified('the API returned no user_agent for the current session: the "Browser on OS" label was not exercised');
    // no country is shown or claimed
    await expect(a.getByText(/country|new device/i)).toHaveCount(0);

    // 2. Sign the other context out from the UI: its token stops working.
    await rowB.getByRole('button', { name: /^Sign out/ }).click();
    await expect(a.getByText('Session signed out').first()).toBeVisible();
    await expect(rowB).toHaveCount(0);
    await expect.poll(async () => (await mySessions(b)).status, { timeout: 30_000 }).toBe(401);
    expect((await mySessions(a)).status).toBe(200); // this context is unaffected

    // 3. A third sign-in, then "Sign out everywhere else" reports how many it ended.
    const c = await ctxC.newPage();
    await signIn(c, 'analyst', OTHER_TENANT);
    const idC = await currentId(c);
    await a.reload(); // the page is already open on /account: a person coming back to it sees the new sign-in after a reload (it also refreshes by itself every 30 s)
    await expect(a.getByRole('heading', { name: 'Your sessions' })).toBeVisible();
    await expect(table.locator(`tr[data-session-id="${idC}"]`)).toBeVisible();
    await a.getByRole('button', { name: 'Sign out everywhere else' }).click();
    const toast = a.getByText(/Signed out \d+ other sessions?/).first();
    await expect(toast).toBeVisible();
    const n = Number(/Signed out (\d+)/.exec((await toast.textContent()) ?? '')?.[1]);
    expect(n).toBeGreaterThanOrEqual(1);
    await expect.poll(async () => (await mySessions(c)).status, { timeout: 30_000 }).toBe(401);
    const after = await mySessions(a);
    expect(after.status).toBe(200);
    expect((after.data ?? []).filter((s) => !s.current)).toHaveLength(0);
    await expect(table.locator('tr[data-session-id]')).toHaveCount(1);
    await expect(a.getByRole('button', { name: 'Sign out everywhere else' })).toBeDisabled();

    // 4. "Sign out everywhere" asks first, then ends this session too and returns to the login page.
    await a.getByRole('button', { name: 'Sign out everywhere', exact: true }).click();
    const dlg = a.getByRole('dialog', { name: 'Sign out everywhere?' });
    await expect(dlg).toBeVisible();
    await dlg.getByRole('button', { name: 'Cancel' }).click();
    expect((await mySessions(a)).status).toBe(200); // cancelling changed nothing
    await a.getByRole('button', { name: 'Sign out everywhere', exact: true }).click();
    await a.getByRole('dialog', { name: 'Sign out everywhere?' }).getByRole('button', { name: 'Sign out everywhere' }).click();
    await expect(a.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible({ timeout: 30_000 });
    expect(new URL(a.url()).pathname).toBe('/login');
    expect(await a.evaluate(() => localStorage.getItem('tp_token'))).toBeNull();
  } finally {
    await ctxA.close();
    await ctxB.close();
    await ctxC.close();
  }
});

test('your sessions: signing out this device from its own row signs the console out', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: process.env.E2E_BASE_URL });
  try {
    const p = await ctx.newPage();
    await signIn(p, 'analyst', OTHER_TENANT);
    const id = await currentId(p);
    await goTo(p, '/account', /Account/);
    await p.getByRole('table', { name: 'Your sessions' }).locator(`tr[data-session-id="${id}"]`).getByRole('button', { name: 'Sign out this device' }).click();
    await expect(p.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible({ timeout: 30_000 });
    expect(await p.evaluate(() => localStorage.getItem('tp_token'))).toBeNull();
  } finally {
    await ctx.close();
  }
});

interface Posture {
  generated_at: string;
  checks: { id: string; title: string; status: string; detail: string }[];
  authentication: { mfa: { state: string; detail: string } };
  security_exceptions: { state: string; open_count: number };
  last_scan: { state: string; scanned_at: string | null };
}

test('security posture: admin sees every check the API returns and honest "Not reported"; an analyst gets 403 and no nav entry', async ({ page }) => {
  await signIn(page, 'admin');
  const r = await api<Posture>(page, 'GET', '/v1/admin/security-posture');
  test.skip([404, 405, 501].includes(r.status), `backend route not available: security posture -> ${r.status}`);
  expect(r.status, JSON.stringify(r.error)).toBe(200);
  const p = r.data!;

  await expect(page.locator('a[href="/admin/security-posture"]')).toHaveCount(1);
  await goTo(page, '/admin/security-posture', /Security posture/);
  const checks = page.getByRole('table', { name: 'Security checks' });
  await expect(checks.locator('tr[data-check-id]')).toHaveCount(p.checks.length);
  for (const c of p.checks) {
    const row = checks.locator(`tr[data-check-id="${c.id}"]`);
    await expect(row).toContainText(c.title);
    await expect(row).toContainText(c.detail.slice(0, 40));
  }
  await expect(page.getByText(/^Generated /)).toBeVisible();

  // MFA is never "enabled" here: it is the identity provider's
  if (p.authentication.mfa.state === 'delegated_to_idp') await expect(page.getByText('Delegated to your identity provider')).toBeVisible();
  else unverified(`mfa.state was ${p.authentication.mfa.state}: the "delegated to your identity provider" wording was not exercised`);
  await expect(page.getByText(/MFA (is )?(enabled|on)\b/i)).toHaveCount(0);

  // not_reported is stated, never shown as zero or clean
  const exceptions = page.locator('#posture-exceptions');
  const scan = page.locator('#posture-last-scan');
  if (p.security_exceptions.state === 'not_reported') {
    await expect(exceptions.getByText('Not reported')).toBeVisible();
    await expect(exceptions.getByText(/\b0 open/)).toHaveCount(0);
  } else {
    await expect(page.getByTestId('posture-exceptions-open')).toHaveText(String(p.security_exceptions.open_count));
    unverified('security_exceptions.state was "reported": the "Not reported" rendering for exceptions was not exercised on this stack');
  }
  if (p.last_scan.state === 'not_reported') {
    await expect(scan.getByText('Not reported')).toBeVisible();
    await expect(scan.getByText(/clean|all passing/i)).toHaveCount(0);
  } else {
    await expect(scan.getByText(/Scanned/)).toBeVisible();
    unverified('last_scan.state was "reported": the "Not reported" rendering for the last scan was not exercised on this stack');
  }

  // an analyst: no nav entry, the API refuses, and the page says Restricted
  await signOut(page);
  await signIn(page, 'analyst');
  await expect(page.locator('a[href="/admin/security-posture"]')).toHaveCount(0);
  expect((await api(page, 'GET', '/v1/admin/security-posture')).status).toBe(403);
  await goTo(page, '/admin/security-posture', /Security posture/);
  await expect(page.getByRole('heading', { name: 'Restricted' })).toBeVisible();
});

/** A real SigmaHQ rule's description (data/datasets/sigma): the product's own detection content, read from the dataset. */
function sigmaRunbook() {
  const file = path.join(REPO, 'data/datasets/sigma/rules/rules/windows/process_creation/proc_creation_win_certutil_download_direct_ip.yml');
  const yaml = readFileSync(file, 'utf8');
  const field = (k: string) => new RegExp(`^${k}: (.+)$`, 'm').exec(yaml)?.[1]?.trim();
  const title = field('title')!;
  const description = field('description')!;
  const id = field('id')!;
  const refs = [...(/^references:\n((?:\s+- .+\n)+)/m.exec(yaml)?.[1] ?? '').matchAll(/^\s+- (.+)$/gm)].map((m) => m[1]!.trim());
  const text = `${title}\n\n${description}\n\nReferences:\n${refs.map((u) => `- ${u}`).join('\n')}\n\nSource: SigmaHQ rule ${id}`;
  return { title: `${title} (SigmaHQ ${id.slice(0, 8)})`, text, id };
}
const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');

interface Doc { id: string; title: string; kind: string; scope: string; text_sha256: string }

test('knowledge documents: add a real runbook, see it listed, duplicate says already loaded, view as text, delete', async ({ page }) => {
  const rb = sigmaRunbook();
  await signIn(page, 'admin');
  const probe = await api<Doc[]>(page, 'GET', '/v1/knowledge-docs?limit=1');
  test.skip([404, 405, 501].includes(probe.status), `backend route not available: knowledge documents -> ${probe.status}`);
  expect(probe.status, JSON.stringify(probe.error)).toBe(200);

  // start clean: a copy left by an interrupted earlier run would make the first add a duplicate
  const listAll = async () => (await api<Doc[]>(page, 'GET', '/v1/knowledge-docs?limit=200')).data ?? [];
  const mine = async () => (await listAll()).find((d) => d.text_sha256 === sha256(rb.text) && d.scope === 'tenant');
  const leftover = await mine();
  if (leftover) expect((await api(page, 'DELETE', `/v1/knowledge-docs/${leftover.id}`)).status).toBe(204);

  let createdId: string | null = null;
  try {
    await goTo(page, '/admin/knowledge', /Knowledge documents/);
    const table = page.getByRole('table', { name: 'Knowledge documents' });

    // a shared (global) document, when the stack has one on the first page, is marked and read-only
    const shared = (await listAll()).slice(0, 50).find((d) => d.scope === 'global');
    if (shared) {
      const sr = table.locator(`tr[data-doc-id="${shared.id}"]`);
      await expect(sr.getByText('Shared')).toBeVisible();
      await expect(sr.getByRole('button', { name: /^Delete/ })).toHaveCount(0);
    } else unverified('no shared (global) knowledge document on the first page of this stack: the "Shared" pill and read-only row were not exercised');

    // add
    await page.getByRole('button', { name: 'Add document' }).first().click();
    const add = page.getByRole('dialog', { name: 'Add a knowledge document' });
    await add.getByLabel('Title').fill(rb.title);
    await add.getByLabel('Kind').selectOption('runbook');
    await add.getByLabel('Text').fill(rb.text);
    await expect(add.getByTestId('knowledge-char-count')).toContainText(`${[...rb.text].length.toLocaleString('en-US')} / 200,000`);
    await add.getByLabel('Metadata (optional JSON object)').fill('[1]');
    await expect(add.getByText(/must be a JSON object/)).toBeVisible();
    await add.getByLabel('Metadata (optional JSON object)').fill(JSON.stringify({ source: 'SigmaHQ', rule_id: rb.id }));
    await expect(add.getByText(/must be a JSON object/)).toHaveCount(0);
    await add.getByRole('button', { name: 'Add document' }).click();
    await expect(add).toHaveCount(0, { timeout: 30_000 });
    const row = table.locator('tr[data-doc-id]', { hasText: rb.title });
    await expect(row).toBeVisible();
    createdId = await row.getAttribute('data-doc-id');
    expect(createdId).toMatch(/^kdoc_/);
    await expect(row.getByText('Runbook')).toBeVisible();
    await expect(row.getByText('This tenant')).toBeVisible();
    await expect(row).toContainText(sha256(rb.text).slice(0, 12));

    // the API agrees: stored text, kind and hash; the create response never echoed the text
    const got = await api<Doc & { text: string; metadata: { source?: string } }>(page, 'GET', `/v1/knowledge-docs/${createdId}`);
    expect(got.status).toBe(200);
    expect(got.data!.text).toBe(rb.text);
    expect(got.data!.kind).toBe('runbook');
    expect(got.data!.text_sha256).toBe(sha256(rb.text));
    expect(got.data!.metadata.source).toBe('SigmaHQ');

    // the same text again: "Already loaded", with a way to open the existing one
    await page.getByRole('button', { name: 'Add document' }).first().click();
    const again = page.getByRole('dialog', { name: 'Add a knowledge document' });
    await again.getByLabel('Title').fill(`${rb.title} (copy)`);
    await again.getByLabel('Text').fill(rb.text);
    await again.getByRole('button', { name: 'Add document' }).click();
    await expect(again.getByText('Already loaded')).toBeVisible({ timeout: 30_000 });
    await again.getByRole('button', { name: 'Open the existing document' }).click();
    const view = page.getByRole('dialog', { name: rb.title });
    await expect(view).toBeVisible();
    expect(await view.getByTestId('knowledge-doc-text').textContent()).toBe(rb.text); // plain text, character for character
    await expect(view.getByTestId('knowledge-doc-sha')).toHaveText(sha256(rb.text));
    expect((await listAll()).filter((d) => d.text_sha256 === sha256(rb.text) && d.scope === 'tenant')).toHaveLength(1); // no second copy
    await view.getByRole('button', { name: 'Close dialog' }).click();

    // delete behind a confirm
    await row.getByRole('button', { name: `Delete ${rb.title}` }).click();
    const del = page.getByRole('dialog', { name: 'Delete this document?' });
    await del.getByRole('button', { name: 'Cancel' }).click();
    await expect(row).toBeVisible();
    await row.getByRole('button', { name: `Delete ${rb.title}` }).click();
    await page.getByRole('dialog', { name: 'Delete this document?' }).getByRole('button', { name: 'Delete document' }).click();
    await expect(row).toHaveCount(0, { timeout: 30_000 });
    expect((await api(page, 'GET', `/v1/knowledge-docs/${createdId}`)).status).toBe(404);
    createdId = null;
  } finally {
    if (createdId) await api(page, 'DELETE', `/v1/knowledge-docs/${createdId}`); // leave nothing behind if a step failed
    const left = await mine();
    if (left) await api(page, 'DELETE', `/v1/knowledge-docs/${left.id}`);
  }

  // an analyst: no nav entry, the API refuses
  await signOut(page);
  await signIn(page, 'analyst');
  await expect(page.locator('a[href="/admin/knowledge"]')).toHaveCount(0);
  expect((await api(page, 'GET', '/v1/knowledge-docs')).status).toBe(403);
  await goTo(page, '/admin/knowledge', /Knowledge documents/);
  await expect(page.getByRole('heading', { name: 'Restricted' })).toBeVisible();
});
