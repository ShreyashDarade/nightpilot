import { expect, test, type Page } from '@playwright/test';
import { goTo, requireLiveStack, signIn } from './support/live';

/**
 * The CSP the edge really sends (deploy/prod/web/postbuild.mjs -> Caddy), proven in a real browser against the live stack:
 * the header is there with report-uri, the main screens, a dialog, the menus and the theme toggle raise no violation, and a
 * deliberate violation is blocked AND reported to /csp-report. Needs the Caddy edge as E2E_BASE_URL (a dev server sends no CSP,
 * so the header checks skip there).
 */
requireLiveStack();
test.use({ trace: 'off' });

async function watch(page: Page) {
  const violations: string[] = [];
  const reports: string[] = [];
  page.on('console', (m) => {
    if (/Content Security Policy/i.test(m.text())) violations.push(m.text().slice(0, 240));
  });
  page.on('request', (r) => {
    if (r.url().includes('/csp-report')) reports.push(r.method());
  });
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      const w = window as unknown as { __csp?: string[] };
      (w.__csp ??= []).push(`${e.violatedDirective} blocked ${e.blockedURI || 'inline'} at ${e.sourceFile}:${e.lineNumber}`);
    });
  });
  const collect = async () => [...violations, ...((await page.evaluate(() => (window as unknown as { __csp?: string[] }).__csp ?? []).catch(() => [])) as string[])];
  return { collect, reports };
}

test('the edge sends a strict CSP with report-uri, the console raises no violation, and a violation is reported', async ({ page }) => {
  test.setTimeout(240_000); // the delivery wait below can take up to 90 s
  const { collect, reports } = await watch(page);
  // With `report-to csp` in the policy Chromium sends violations through the Reporting API (a batched request made by the browser's
  // network service), which page.on('request') never sees. The DevTools protocol exposes the Reporting API queue, so ask it.
  const cdp = await page.context().newCDPSession(page);
  const queued: { type: string; destination: string; id: string }[] = [];
  const delivered = new Set<string>();
  cdp.on('Network.reportingApiReportAdded', (e: { report: { id: string; type: string; destination: string } }) => queued.push(e.report));
  cdp.on('Network.reportingApiReportUpdated', (e: { report: { id: string; status: string } }) => e.report.status === 'Success' && delivered.add(e.report.id));
  await cdp.send('Network.enable');
  await cdp.send('Network.enableReportingApi', { enable: true });
  const res = await page.goto('/login');
  const csp = res?.headers()['content-security-policy'];
  test.skip(!csp, 'no CSP header: not the Caddy edge (a dev server does not send one)');
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("script-src 'self'");
  expect(csp).not.toMatch(/unsafe-eval/);
  expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/);
  expect(csp).toContain('report-uri /csp-report'); // Firefox and Safari
  expect(csp).toContain('report-to csp'); // Chromium: names the endpoint in the Reporting-Endpoints header
  expect(res?.headers()['reporting-endpoints']).toBe('csp="/csp-report"');

  await signIn(page, 'admin');
  const pages: [string, RegExp][] = [
    ['/alerts', /Alert/],
    ['/incidents', /Incidents/],
    ['/cases', /Cases/],
    ['/graph', /graph/i],
    ['/hunting', /Hunt/],
    ['/intel', /intelligence/i],
    ['/reports', /SOC reporting/],
    ['/integrations', /Integrations/],
    ['/rules', /Detection rules/],
    ['/admin/users', /Users/],
    ['/admin/notifications', /Notifications/],
    ['/admin/compliance', /compliance/i],
    ['/admin/ai', /AI/],
    ['/admin/audit', /Audit/],
  ];
  for (const [p, h] of pages) await goTo(page, p, h);

  // Radix dialog (scroll lock styles), dropdown, theme toggle and the command palette
  await goTo(page, '/admin/notifications', /Notifications/);
  await page.getByRole('button', { name: 'Add channel' }).click();
  await expect(page.getByRole('dialog', { name: 'Add a notification channel' })).toBeVisible();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: /^Account menu for/ }).click();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: /Switch to (light|dark) theme/ }).click();
  await page.keyboard.press('Control+k');
  await expect(page.getByPlaceholder(/Type a command/)).toBeVisible();
  await page.keyboard.press('Escape');

  const seen = await collect();
  expect(seen, seen.join('\n')).toEqual([]);

  // Deliberate violation, after the clean count: an injected inline script must be blocked and reported to report-uri.
  const before = reports.length;
  const queuedBefore = queued.length;
  await page.evaluate(() => {
    const s = document.createElement('script');
    s.textContent = 'window.__probe = 1';
    document.body.appendChild(s);
  });
  await expect.poll(async () => (await collect()).length, { timeout: 10_000 }).toBeGreaterThan(0);
  expect(await page.evaluate(() => (window as unknown as { __probe?: number }).__probe)).toBeUndefined();
  // Reported: the browser queued a csp-violation report for the endpoint named in the header ("csp" -> /csp-report), or, in a browser that
  // honours only report-uri, made the POST itself.
  await expect
    .poll(() => reports.length - before + queued.slice(queuedBefore).filter((r) => r.type === 'csp-violation' && r.destination === 'csp').length, { timeout: 15_000 })
    .toBeGreaterThan(0);
  // Delivery: Chromium batches reports (about a minute). Wait for the browser to say it was delivered; if it is not delivered inside the
  // wait, say so: the edge's own access log (Caddy, /csp-report) is then the place to confirm it, and this run does not claim it.
  const sent = await expect
    .poll(() => delivered.size, { timeout: 90_000, intervals: [3_000] })
    .toBeGreaterThan(0)
    .then(() => true, () => false);
  if (!sent) test.info().annotations.push({ type: 'unverified', description: 'the violation report was queued for /csp-report but the browser had not reported it delivered within 90 s; confirm in the Caddy access log' });
});
