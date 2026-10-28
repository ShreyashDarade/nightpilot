import { expect, test, type Page } from '@playwright/test';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Strict CSP: serves the production build (`npm run build`, mock mode) with a CSP that has no 'unsafe-inline'
 * or 'unsafe-eval', walks the main pages and dialogs, and fails on any securitypolicyviolation.
 */
export const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  // the build's API origin (VITE_API_URL; same-origin deployments need only 'self')
  `connect-src 'self' ${process.env.E2E_CSP_API ?? 'http://localhost:8000'}`,
  "worker-src 'self'",
  "manifest-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

const DIST = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../dist');
const PORT = Number(process.env.E2E_CSP_PORT ?? 5191);
const TYPES: Record<string, string> = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.woff': 'font/woff', '.json': 'application/json', '.map': 'application/json', '.png': 'image/png' };

let server: Server | null = null;
test.beforeAll(async () => {
  test.skip(!existsSync(path.join(DIST, 'index.html')), 'Run `npm run build` first: this spec serves dist/ with a strict CSP.');
  server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x');
    let file = path.join(DIST, decodeURIComponent(url.pathname));
    if (!file.startsWith(DIST) || !existsSync(file) || statSync(file).isDirectory()) file = path.join(DIST, 'index.html'); // SPA fallback
    res.writeHead(200, {
      'Content-Type': TYPES[path.extname(file)] ?? 'application/octet-stream',
      'Content-Security-Policy': STRICT_CSP,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      ...(file.endsWith('mockServiceWorker.js') ? { 'Service-Worker-Allowed': '/' } : {}),
    });
    res.end(readFileSync(file));
  });
  await new Promise<void>((r) => server!.listen(PORT, '127.0.0.1', r));
});
test.afterAll(async () => {
  await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
});

async function watch(page: Page) {
  const violations: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error' && /Content Security Policy/i.test(m.text())) violations.push(m.text().slice(0, 240));
  });
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      const w = window as unknown as { __csp?: string[] };
      (w.__csp ??= []).push(`${e.violatedDirective} blocked ${e.blockedURI || 'inline'} at ${e.sourceFile}:${e.lineNumber}`);
    });
  });
  return async () => [...violations, ...((await page.evaluate(() => (window as unknown as { __csp?: string[] }).__csp ?? [])) as string[])];
}

test('the production build runs under a strict CSP with no violations', async ({ page }) => {
  const base = `http://127.0.0.1:${PORT}`;
  const collect = await watch(page);
  const res = await page.goto(`${base}/login`);
  expect(res?.headers()['content-security-policy']).toBe(STRICT_CSP);
  await page.getByRole('button', { name: /Platform admin/ }).first().click();
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Overview', exact: true })).toBeVisible({ timeout: 60_000 });
  let seen = await collect();
  expect(seen, seen.join('\n')).toEqual([]);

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
    ['/admin/compliance', /compliance/],
    ['/admin/ai', /AI/],
    ['/admin/audit', /Audit/],
  ];
  for (const [p, h] of pages) {
    // client-side navigation keeps the mock state and exercises lazy chunks
    await page.evaluate((to) => {
      history.pushState(null, '', to);
      dispatchEvent(new PopStateEvent('popstate'));
    }, p);
    await expect(page.getByRole('heading', { level: 1, name: h }).first()).toBeVisible({ timeout: 60_000 });
  }
  // Radix dialog (scroll lock styles), dropdown and theme toggle
  await page.evaluate(() => {
    history.pushState(null, '', '/admin/notifications');
    dispatchEvent(new PopStateEvent('popstate'));
  });
  await page.getByRole('button', { name: 'Add channel' }).click();
  await expect(page.getByRole('dialog', { name: 'Add a notification channel' })).toBeVisible();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: /^Account menu for/ }).click();
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: /Switch to (light|dark) theme/ }).click();
  await page.keyboard.press('Control+k');
  await expect(page.getByPlaceholder(/Type a command/)).toBeVisible();
  await page.keyboard.press('Escape');

  seen = await collect();
  expect(seen, seen.join('\n')).toEqual([]);
});
