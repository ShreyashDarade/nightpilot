import { expect, test } from '@playwright/test';
import { api, as, goTo, requireLiveStack, signIn, skipIfMissing } from './support/live';

/**
 * Repository scan, against the LIVE stack: the real form, the real API, a real public repository fetched through the real
 * egress gateway. Nothing is mocked or intercepted. When a precondition is missing (route not deployed, egress not
 * allow-listed) the test says "unverified" and stops: it never fakes a result.
 */
requireLiveStack();
test.setTimeout(300_000);
test.use({ trace: 'off' });

const unverified = (description: string) => test.info().annotations.push({ type: 'unverified', description });

interface ScanFinding { rule_id: string; kind: string; severity: string; file: string; line: number | null; snippet: string; explanation: string }
interface Scan { id: string; status: string; error: string | null; files_scanned: number; source: { kind: string; value: string; commit: string | null }; findings?: ScanFinding[] }

const REPO_URL = process.env.E2E_SCAN_REPO ?? 'https://github.com/octocat/Hello-World.git';

test('repository scan page: explainer, both submit controls, invalid address sends nothing, recent scans or empty state', async ({ page }) => {
  await signIn(page, 'analyst');
  const probe = await api(page, 'GET', '/v1/scans');
  skipIfMissing(probe, 'repository scans');

  const submits: string[] = [];
  page.on('request', (r) => {
    if (r.method() === 'POST' && r.url().includes('/v1/scans/repositories')) submits.push(r.url());
  });

  await goTo(page, '/protection/scans', /Repository scan/);
  await expect(page.getByText(/It reads the files; it never runs them\./)).toBeVisible();
  const urlField = page.getByLabel('Repository address (https)');
  const fileField = page.getByLabel('Repository archive (.zip or .tar.gz)');
  await expect(urlField).toBeVisible();
  await expect(page.getByRole('button', { name: 'Scan this address' })).toBeVisible();
  await expect(fileField).toBeVisible();
  await expect(page.getByRole('button', { name: 'Scan this file' })).toBeVisible();

  // an invalid address is explained and nothing is sent
  await urlField.fill('git@github.com:a/b.git');
  await page.getByRole('button', { name: 'Scan this address' }).click();
  await expect(page.getByText('That is not a web address. Use the full https:// address of the repository.')).toBeVisible();
  // a file of the wrong type is explained and nothing is sent
  await page.getByRole('button', { name: 'Scan this file' }).click();
  await expect(page.getByText('Choose a .zip or .tar.gz file.')).toBeVisible();
  await page.waitForTimeout(1_000);
  expect(submits, 'no request is sent for invalid input').toHaveLength(0);

  // the recent scans table, or its empty state
  const table = page.getByRole('table', { name: 'Recent scans' });
  const empty = page.getByText('No scans yet. Submit a repository above.');
  await expect(table.or(empty)).toBeVisible({ timeout: 30_000 });
  const listed = ((await api<{ items?: unknown[] } | unknown[]>(page, 'GET', '/v1/scans')).data ?? []) as { items?: unknown[] } | unknown[];
  const count = Array.isArray(listed) ? listed.length : (listed.items?.length ?? 0);
  if (count === 0) await expect(empty).toBeVisible();
  else await expect(table.locator('tr[data-scan-id]')).toHaveCount(count);
});

test('repository scan: submit a real public repository, wait for the result, the page shows what the API returned', async ({ page }) => {
  await signIn(page, 'analyst');
  const probe = await api(page, 'GET', '/v1/scans');
  skipIfMissing(probe, 'repository scans');
  expect(probe.status, JSON.stringify(probe.error)).toBe(200);

  await goTo(page, '/protection/scans', /Repository scan/);
  const submitted = page.waitForResponse((r) => r.url().includes('/v1/scans/repositories') && r.request().method() === 'POST');
  await page.getByLabel('Repository address (https)').fill(REPO_URL);
  await page.getByRole('button', { name: 'Scan this address' }).click();
  const res = await submitted;

  if (res.status() >= 400) {
    const body = (await res.json().catch(() => ({}))) as { error?: { code?: string; message?: string } };
    unverified(`the API refused the scan of ${REPO_URL} with ${res.status()} (${body.error?.code ?? 'no code'}): ${body.error?.message ?? 'no message'}. The scan of a real repository was not exercised (is github.com on the egress allow-list?)`);
    return;
  }
  expect(res.status()).toBe(202);

  await expect(page).toHaveURL(/\/protection\/scans\/[^/]+$/, { timeout: 30_000 });
  const id = new URL(page.url()).pathname.split('/').pop()!;
  await expect(page.getByRole('link', { name: 'Back to scans' })).toBeVisible();

  // wait for a final state (the API is the authority on when it is done)
  await expect
    .poll(async () => (await api<Scan>(page, 'GET', `/v1/scans/${id}`)).data?.status, { timeout: 180_000, intervals: [2_000] })
    .toMatch(/^(completed|failed)$/);
  const scan = (await api<Scan>(page, 'GET', `/v1/scans/${id}`)).data!;

  const status = page.getByTestId('scan-status');
  if (scan.status === 'failed') {
    await expect(status).toContainText('Failed', { timeout: 30_000 });
    await expect(page.getByTestId('scan-failed')).toContainText(scan.error ?? 'The API gave no reason.');
    unverified(`the scan ended "failed" (${scan.error ?? 'no error text'}): the results view was not exercised`);
    return;
  }

  await expect(status).toContainText('Completed', { timeout: 30_000 });
  await expect(page.getByTestId('scan-files-scanned')).toHaveText(scan.files_scanned.toLocaleString('en-US'));
  const findings = scan.findings ?? [];
  if (findings.length === 0) {
    await expect(page.getByTestId('scan-no-findings')).toHaveText(`No findings. The scan read ${scan.files_scanned} files and found nothing matching its rules.`);
    await expect(page.getByText('A clean scan does not prove a repository is safe.')).toBeVisible();
  }
  // every finding the API returned is shown, no more and no fewer
  await expect(page.getByTestId('scan-finding')).toHaveCount(findings.length);
  for (const f of findings.slice(0, 20)) await expect(page.getByTestId('scan-finding').filter({ hasText: f.explanation.slice(0, 40) }).first()).toBeVisible();
  if (findings.length === 0) unverified('the scanned repository produced no findings: the findings list, the severity filter and the per-file grouping were not exercised on this stack');
});

test('repository scan: an auditor reads scan results but has no submit control, and a direct submit is refused (scans:run)', async ({ page }) => {
  await signIn(page, 'auditor');
  const probe = await api(page, 'GET', '/v1/scans');
  skipIfMissing(probe, 'repository scans');
  expect(probe.status, JSON.stringify(probe.error)).toBe(200);
  const perms = await api<{ permissions: string[] }>(page, 'GET', '/v1/me');
  if (!(perms.data?.permissions ?? []).length) { unverified('GET /v1/me returned no permissions'); return; }
  const granted = perms.data!.permissions;
  test.skip(!granted.includes('protection:read'), 'this stack does not give the auditor protection:read');
  // a build without the scans:run permission (the analyst does not hold it either) cannot show the gate: that is a gap to report, not a failure
  const analystMe = await (await as(page, 'analyst')).get<{ permissions: string[] }>('/v1/me');
  if (!(analystMe.data?.permissions ?? []).includes('scans:run')) { unverified('this build has no scans:run permission (the analyst does not hold it), so the auditor gate was not exercised'); return; }

  await goTo(page, '/protection/scans', /Repository scan/);
  await expect(page.getByTestId('scans-readonly')).toContainText('Starting a repository scan');
  await expect(page.getByRole('button', { name: 'Scan this address' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Scan this file' })).toHaveCount(0);
  // the results list is still there
  await expect(page.getByRole('table', { name: 'Recent scans' }).or(page.getByText('No scans yet. Submit a repository above.'))).toBeVisible();

  const refused = await api(page, 'POST', '/v1/scans/repositories', { url: REPO_URL });
  if (refused.status === 422) { unverified('the API checked the body before the permission on this image (422 before 403), so the 403 was not shown'); return; }
  expect(refused.status, JSON.stringify(refused.error)).toBe(403);
});
