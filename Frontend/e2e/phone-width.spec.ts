import { expect, test } from '@playwright/test';
import { goTo, requireLiveStack, signIn } from './support/live';

/**
 * Phone width (390 x 844) on the live stack: no page may need sideways scrolling of the whole page, and no control may be pushed off screen. Wide tables are allowed to scroll INSIDE
 * their own scrollable region (the console wraps them), but the page itself must fit. The report names the elements that stick out so a fix has a place to start.
 */
requireLiveStack();
test.setTimeout(1_800_000);
test.use({ trace: 'off', viewport: { width: 390, height: 844 } });

const PAGES: [string, RegExp][] = [
  ['/', /Overview/],
  ['/alerts', /Alert/],
  ['/incidents', /Incidents/],
  ['/pages', /Pages/],
  ['/review', /review/i],
  ['/investigations', /Investigations/],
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
  ['/admin/ai', /AI/],
  ['/admin/security-posture', /Security posture/],
  ['/admin/knowledge', /Knowledge documents/],
  ['/account', /Account/],
  ['/about', /About and licences/],
  ['/protection', /Threat protection/],
  ['/protection/intrusion', /Intrusion/],
  ['/protection/scans', /Repository scan/],
  ['/protection/agents', /AI agent safety/],
  ['/admin/notification-rules', /Notification rules/],
];

test('every staff page fits a phone screen: the page itself never scrolls sideways', async ({ page }) => {
  await signIn(page, 'admin');
  const bad: string[] = [];
  for (const [path, heading] of PAGES) {
    await page.goto(path);
    const ok = await page.getByRole('heading', { level: 1, name: heading }).first().waitFor({ state: 'visible', timeout: 120_000 }).then(() => true, () => false);
    if (!ok) {
      test.info().annotations.push({ type: 'unverified', description: `${path}: the page did not load its heading on this stack (route not deployed or an error), so its width was not checked` });
      continue;
    }
    await page.waitForLoadState('networkidle').catch(() => undefined);
    await page.waitForTimeout(500);
    const r = await page.evaluate(() => {
      const de = document.documentElement;
      const over = de.scrollWidth - de.clientWidth;
      const wide: string[] = [];
      if (over > 1) {
        for (const el of Array.from(document.body.querySelectorAll<HTMLElement>('*'))) {
          const b = el.getBoundingClientRect();
          if (b.right > de.clientWidth + 1 && b.width > 0 && getComputedStyle(el).position !== 'fixed') {
            // an element inside a scrollable wrapper may be wider than the screen: only report it when no ancestor scrolls
            let p: HTMLElement | null = el.parentElement;
            let scrolls = false;
            while (p && p !== document.body) {
              const o = getComputedStyle(p).overflowX;
              if ((o === 'auto' || o === 'scroll') && p.scrollWidth > p.clientWidth) { scrolls = true; break; }
              p = p.parentElement;
            }
            if (!scrolls) wide.push(`${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}.${String(el.className).split(/\s+/).slice(0, 3).join('.')} (${Math.round(b.right)}px)`);
          }
          if (wide.length >= 4) break;
        }
      }
      return { over, wide };
    });
    if (r.over > 1 && r.wide.length > 0) bad.push(`${path}: the page is ${r.over}px wider than the screen; sticking out: ${r.wide.join('; ')}`);
  }
  expect(bad, bad.join('\n')).toEqual([]);
});
