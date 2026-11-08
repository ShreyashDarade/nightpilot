import AxeBuilder from '@axe-core/playwright';
import { test, expect, type Page } from '@playwright/test';
import { api, requireLiveStack, signIn } from './support/live';

/** axe-core on every main page, in both themes, against the live stack: zero serious or critical violations (WCAG 2.1 A/AA rules). */
requireLiveStack();
// Long multi-page tests: a retained trace is hundreds of MB and adds nothing to an axe report.
test.use({ trace: 'off' });
const STAFF: [string, RegExp][] = [
  ['/', /Overview/],
  ['/alerts', /Alert/],
  ['/incidents', /Incidents/],
  ['/pages', /Pages/],
  ['/review', /review/i],
  ['/investigations', /Investigations/],
  ['/graph', /graph/i],
  ['/cases', /Cases/],
  ['/hunting', /Hunt/],
  ['/intel', /intelligence/i],
  ['/reports', /SOC reporting/],
  ['/automation', /Approval/],
  ['/decoys', /Decoys/],
  ['/identities', /identities/i],
  ['/rules', /Detection rules/],
  ['/integrations', /Integrations/],
  ['/admin/audit', /Audit/],
  ['/admin/users', /Users/],
  ['/admin/notifications', /Notifications/],
  ['/admin/compliance', /compliance/],
  ['/admin/ingestion', /Ingestion/],
  ['/admin/ai', /AI/],
  ['/admin/agent-safety', /safety/i],
  ['/protection', /Threat protection/],
  ['/protection/intrusion', /Intrusion/],
  ['/protection/scans', /Repository scan/],
  ['/protection/agents', /AI agent safety/],
  ['/admin/notification-rules', /Notification rules/],
  ['/admin/security-posture', /Security posture/],
  ['/admin/knowledge', /Knowledge documents/],
  ['/account', /Account/],
  ['/about', /About and licences/],
];
const PORTAL: [string, RegExp][] = [
  ['/portal', /Overview/],
  ['/portal/incidents', /Incidents/],
  ['/portal/cases', /Cases/],
  ['/portal/reports', /Reports/],
];

async function go(page: Page, path: string, h: RegExp) {
  await page.evaluate((to) => {
    history.pushState(null, '', to);
    dispatchEvent(new PopStateEvent('popstate'));
  }, path);
  await expect(page.getByRole('heading', { level: 1, name: h }).first()).toBeVisible({ timeout: 60_000 });
  // let lazy data and entrance animations settle (axe reads computed colours)
  await page.waitForLoadState('networkidle').catch(() => undefined);
  await page.waitForTimeout(700);
}

async function audit(page: Page, label: string) {
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  return r.violations
    .filter((v) => v.impact === 'serious' || v.impact === 'critical')
    .map((v) => `${label}: [${v.impact}] ${v.id} — ${v.help} (${v.nodes.length}): ${v.nodes.slice(0, 4).map((n) => `${n.target.join(' ')} ${n.any[0]?.message?.replace(/\s+/g, ' ').slice(0, 160) ?? ''}`).join(' | ')}`);
}

async function setTheme(page: Page, theme: 'dark' | 'light') {
  await page.evaluate((t) => {
    localStorage.setItem('tp_theme', t);
    document.documentElement.dataset.theme = t;
  }, theme);
}

for (const theme of ['dark', 'light'] as const) {
  test(`staff console pages have no serious/critical axe violations (${theme})`, async ({ page }) => {
    test.setTimeout(420_000);
    await page.goto('/login');
    await setTheme(page, theme);
    // the login card fades in: audit its settled colours, not a frame of the entrance animation
    await page.getByRole('button', { name: 'Sign in', exact: true }).waitFor();
    await page.waitForTimeout(1200);
    const login = await audit(page, `${theme} /login`);
    await signIn(page, 'admin');
    await setTheme(page, theme);
    const found: string[] = [...login];
    for (const [p, h] of STAFF) {
      await go(page, p, h);
      found.push(...(await audit(page, `${theme} ${p}`)));
    }
    // an alert detail page, for a real alert of this tenant
    const first = (await api<{ id: string }[]>(page, 'GET', '/v1/alerts?limit=1')).data?.[0];
    if (first) {
      await go(page, `/alerts/${first.id}`, /./);
      found.push(...(await audit(page, `${theme} /alerts/<id>`)));
    }
    expect(found, found.join('\n')).toEqual([]);
  });

  // the parts of the protection pages that are not in the page list above: the other categories, the Detectors tab, an open Settings dialog, an open Register-agent dialog and a finished scan
  test(`protection pages: categories, detector settings dialog, register-agent dialog and scan detail have no serious/critical axe violations (${theme})`, async ({ page }) => {
    test.setTimeout(300_000);
    await page.goto('/login');
    await setTheme(page, theme);
    await signIn(page, 'admin');
    await setTheme(page, theme);
    const found: string[] = [];
    for (const [p, h] of [['/protection/implant', /Remote access trojan/], ['/protection/supply_chain', /Malicious code/], ['/protection/ai_agent', /AI agent/]] as [string, RegExp][]) {
      await go(page, p, h);
      found.push(...(await audit(page, `${theme} ${p}`)));
    }
    // the Detectors tab of a category and the Settings dialog of its first detector
    await go(page, '/protection/implant', /Remote access trojan/);
    await page.getByRole('tab', { name: /^Detectors/ }).click();
    await page.waitForTimeout(700);
    found.push(...(await audit(page, `${theme} /protection/implant detectors tab`)));
    await page.getByRole('button', { name: 'Settings' }).first().click();
    await expect(page.getByRole('dialog', { name: /^Settings:/ })).toBeVisible();
    await page.waitForTimeout(500);
    found.push(...(await audit(page, `${theme} detector settings dialog`)));
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog')).toHaveCount(0);
    // the Register agent dialog (opened, audited, closed with Escape: nothing is saved)
    await go(page, '/protection/agents', /AI agent safety/);
    await page.getByRole('button', { name: 'Register agent' }).click();
    await expect(page.getByRole('dialog', { name: 'Register an AI agent' })).toBeVisible();
    await page.waitForTimeout(500);
    found.push(...(await audit(page, `${theme} register agent dialog`)));
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog')).toHaveCount(0);
    // a finished scan of this tenant, if there is one
    const scan = ((await api<{ id: string; status: string }[]>(page, 'GET', '/v1/scans/repositories')).data ?? []).find((x) => x.status === 'completed');
    if (scan) {
      await go(page, `/protection/scans/${scan.id}`, /./);
      found.push(...(await audit(page, `${theme} /protection/scans/<id>`)));
    } else {
      test.info().annotations.push({ type: 'unverified', description: 'no finished scan in this tenant: the scan detail page was not audited' });
    }
    expect(found, found.join(String.fromCharCode(10))).toEqual([]);
  });

  test(`customer portal pages have no serious/critical axe violations (${theme})`, async ({ page }) => {
    await page.goto('/login');
    await setTheme(page, theme);
    await signIn(page, 'viewer');
    const found: string[] = [];
    for (const [p, h] of PORTAL) {
      await go(page, p, h);
      found.push(...(await audit(page, `${theme} ${p}`)));
    }
    expect(found, found.join('\n')).toEqual([]);
  });
}
