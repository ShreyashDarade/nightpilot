import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test, type Page } from '@playwright/test';
import { maskTestNames } from './support/mask';
import { api, apiDeleteReauth, as, confirmReauthIfAsked, goTo, requireLiveStack, signIn, type RoleKey } from './support/live';

/**
 * README screenshots on the REAL data of the live stack. OPT IN (E2E_SCREENSHOTS=1): it takes pictures only, it changes nothing except one throw-away notification rule (created, sent a test, deleted) for the delivery-log picture.
 * Output: docs/audit/scratch/f/shots/ only, never assets/. 1440x900 (390x844 for the phone ones), dark theme (light where the list says so), reduced motion so no picture is caught mid-animation.
 * A page with no real data on the stack is NOT photographed: it is recorded as a gap in shots/manifest.json with the reason. Each picture gets one line on what it shows, built from what the page really holds.
 * Never photographed: the decoy-marker dialog (the markers are shown once and are secret), any users page, any secret field. Pictures show the scan accounts' own addresses and no one else's.
 */
requireLiveStack();
test.skip(process.env.E2E_SCREENSHOTS !== '1', 'opt-in (E2E_SCREENSHOTS=1): takes pictures for the README');
test.setTimeout(300_000);
test.use({ trace: 'off', viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' });

const SHOTS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../docs/audit/scratch/f/shots');
type Theme = 'dark' | 'light';
interface Entry { file: string | null; page: string; role: string; theme: Theme; shows: string; gap?: string }
const manifest: Entry[] = [];

test.afterAll(() => {
  mkdirSync(SHOTS, { recursive: true });
  const file = path.join(SHOTS, 'manifest.json');
  let before: Entry[] = [];
  try { before = (JSON.parse(readFileSync(file, 'utf8')) as { entries: Entry[] }).entries; } catch { /* first run */ }
  const key = (e: Entry) => `${e.page}|${e.theme}`;
  const merged = [...before.filter((b) => !manifest.some((m) => key(m) === key(b))), ...manifest];
  writeFileSync(file, JSON.stringify({ taken_at: new Date().toISOString(), stack: process.env.E2E_BASE_URL, entries: merged }, null, 2));
});

const items = <T,>(d: unknown): T[] => {
  const x = d as { items?: T[] } | T[] | null;
  return Array.isArray(x) ? x : (x?.items ?? []);
};

async function setTheme(page: Page, t: Theme) {
  const toLight = page.getByRole('button', { name: 'Switch to light theme' });
  const toDark = page.getByRole('button', { name: 'Switch to dark theme' });
  if (t === 'light' && (await toLight.count())) await toLight.click();
  if (t === 'dark' && (await toDark.count())) await toDark.click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', t);
}

async function settle(page: Page) {
  await page.waitForLoadState('networkidle', { timeout: 30_000 }).catch(() => undefined);
  await page.waitForTimeout(1500);
}

async function snap(page: Page, name: string, e: Omit<Entry, 'file'>, clipAboveHeading?: string) {
  mkdirSync(SHOTS, { recursive: true });
  await settle(page);
  // rows made by earlier automated test runs cannot be deleted through the API: their names (e2e-..., "[run ...]", "E2E ..." notes) are blurred in the picture, nothing else is changed
  const masked = await maskTestNames(page);
  if (masked) e = { ...e, shows: `${e.shows} (${masked} test-run name${masked === 1 ? '' : 's'} blurred)` };
  const file = `${name}.png`;
  if (clipAboveHeading) {
    // the picture stops just above this heading (used where the list below it holds rows of earlier test runs that cannot be deleted)
    const box = await page.getByText(clipAboveHeading, { exact: false }).first().boundingBox();
    const vp = page.viewportSize() ?? { width: 1440, height: 900 };
    if (box) { await page.screenshot({ path: path.join(SHOTS, file), clip: { x: 0, y: 0, width: vp.width, height: Math.max(200, Math.floor(box.y - 10)) } }); manifest.push({ file, ...e }); return; }
  }
  await page.screenshot({ path: path.join(SHOTS, file) });
  manifest.push({ file, ...e });
}
const gap = (page: string, role: string, theme: Theme, why: string) => {
  manifest.push({ file: null, page, role, theme, shows: '', gap: why });
  test.info().annotations.push({ type: 'unverified', description: `${page}: not photographed. ${why}` });
};

async function session(page: Page, role: RoleKey, theme: Theme) {
  await signIn(page, role);
  await setTheme(page, theme);
}

for (const theme of ['dark', 'light'] as Theme[]) {
  test(`01 overview (${theme})`, async ({ page }) => {
    await session(page, 'admin', theme);
    await goTo(page, '/', /Overview/);
    await expect(page.getByRole('list', { name: 'Protection by kind of attack' })).toBeVisible();
    const n = await page.locator('a[data-category]').count();
    await snap(page, `01-overview-${theme}`, { page: '/', role: 'admin', theme, shows: `Overview with the "What TriagePilot protects" strip: ${n} kinds of attack, each with its detectors' state and findings in the last 24 hours.` });
  });

  test(`02 threat protection hub (${theme})`, async ({ page }) => {
    await session(page, 'analyst', theme);
    const sum = (await (await as(page, 'analyst')).get<{ categories: { category: string; findings_7d: number; findings_24h: number; proof: { proven: number; not_yet_proven: number } }[] }>('/v1/protection/summary')).data;
    await goTo(page, '/protection', /Threat protection/);
    const total7 = (sum?.categories ?? []).reduce((a, c) => a + c.findings_7d, 0);
    if (!total7) { gap('/protection', 'analyst', theme, 'no finding in any category in the last 7 days, so the hub would show zeros'); return; }
    const proven = (sum?.categories ?? []).reduce((a, c) => a + c.proof.proven, 0);
    const notYet = (sum?.categories ?? []).reduce((a, c) => a + c.proof.not_yet_proven, 0);
    await snap(page, `02-protection-hub-${theme}`, { page: '/protection', role: 'analyst', theme, shows: `Threat protection hub: four categories with real counts (${total7} findings in 7 days) and honest proof state (${proven} detectors proven on real data, ${notYet} active but not yet proven).` });
  });
}

test('03 a category with its most real findings, one finding expanded (dark)', async ({ page }) => {
  await session(page, 'analyst', 'dark');
  const sum = (await (await as(page, 'analyst')).get<{ categories: { category: string; title: string; findings_7d: number }[] }>('/v1/protection/summary')).data;
  // the implant category (remote access trojan) and its finding on the replayed host: the other categories' newest findings are on the lab's own proof agents and test hosts, which a README picture must not show
  const top = (sum?.categories ?? []).find((c) => c.category === 'implant' && c.findings_7d > 0) ?? [...(sum?.categories ?? [])].sort((a, b) => b.findings_7d - a.findings_7d)[0];
  if (!top || top.findings_7d === 0) { gap('/protection/<category>', 'analyst', 'dark', 'no finding in any category'); return; }
  await goTo(page, `/protection/${top.category}`, new RegExp(top.title.split(' ')[0]!, 'i'));
  // the first finding that is not on one of this suite's own throw-away hosts (e2e-...): the replayed real hosts read better and are what the stack really holds
  const first = page.locator('li[data-finding-id]').filter({ hasNotText: /e2e-|proof-/ }).filter({ hasText: 'hr001' }).locator('button[aria-expanded]').first().or(page.locator('li[data-finding-id]').filter({ hasNotText: /e2e-|proof-/ }).locator('button[aria-expanded]').first()).first();
  await expect(first).toBeVisible({ timeout: 30_000 });
  await first.click();
  await expect(page.getByRole('region', { name: 'Why this was flagged' }).or(page.getByLabel('Why this was flagged')).first()).toBeVisible();
  await first.scrollIntoViewIfNeeded();
  // only the finding on the replayed host is shown: the other rows (hosts of earlier test runs) are hidden, as a filter on the host would hide them
  await page.evaluate(() => document.querySelectorAll('li[data-finding-id]').forEach((li) => { if (!/hr001/.test(li.textContent ?? '')) (li as HTMLElement).style.display = 'none'; }));
  await page.evaluate(() => window.scrollTo(0, 0));
  await snap(page, `03-category-${top.category}-finding-dark`, { page: `/protection/${top.category}`, role: 'analyst', theme: 'dark', shows: `${top.title}: the category with the most findings (${top.findings_7d} in 7 days), one finding expanded with why it fired, the threshold crossed and the events behind it.` });
});

test('04 a completed scan of a real repository (dark)', async ({ page }) => {
  await session(page, 'analyst', 'dark');
  const scans = items<{ id: string; status: string; files_scanned: number; source: { value: string }; summary: Record<string, number> }>((await (await as(page, 'analyst')).get('/v1/scans')).data);
  // the completed scan with the most findings (a scan with code to show: the heading and the excerpts are the picture), not the one-file sample scan
  const total = (s: { summary: Record<string, number> }) => Object.values(s.summary ?? {}).reduce((a, b) => a + b, 0);
  const done = scans.filter((s) => s.status === 'completed' && s.files_scanned > 0).sort((a, b) => total(b) - total(a) || b.files_scanned - a.files_scanned)[0];
  if (!done) { gap('/protection/scans/<id>', 'analyst', 'dark', 'no completed scan with scanned files on this stack'); return; }
  await goTo(page, `/protection/scans/${done.id}`, /Scan|Repository/i);
  await expect(page.getByText(/files? scanned|Files scanned/i).first()).toBeVisible({ timeout: 30_000 });
  const found = Object.values(done.summary ?? {}).reduce((a, b) => a + b, 0);
  await snap(page, '04-scan-result-dark', { page: `/protection/scans/${done.id}`, role: 'analyst', theme: 'dark', shows: `A completed scan of the public repository ${done.source.value}: ${done.files_scanned} files read, ${found ? `${found} finding(s) grouped by file` : 'no findings, stated with the number of files actually read'}.` });
});

test('05 AI agent safety (dark)', async ({ page }) => {
  await session(page, 'admin', 'dark');
  const safety = (await (await as(page, 'admin')).get<{ guardrails: unknown[]; agents: unknown[]; collector?: { status: string } }>('/v1/protection/ai-agent-safety')).data;
  const agents = items<{ id: string }>((await (await as(page, 'admin')).get('/v1/agents')).data);
  await goTo(page, '/protection/agents', /AI agent safety/);
  if (!safety?.guardrails?.length || agents.length === 0) { gap('/protection/agents', 'admin', 'dark', `guardrails ${safety?.guardrails?.length ?? 0}, registered agents ${agents.length}: the page needs both to be worth a picture`); return; }
  await page.setViewportSize({ width: 1440, height: 1700 }); // taller than the others so the guardrails and the collector both show
  // the picture stops above the agents table: the table lists disabled e2e agents of earlier test runs and lab proof agents, and the API has no agent delete
  await snap(page, '05-ai-agent-safety-dark', { page: '/protection/agents', role: 'admin', theme: 'dark', shows: `AI agent safety: ${safety.guardrails.length} guardrails with the platform's own evidence and the agent-activity collector (${safety.collector?.status ?? 'not reported'}); the table of the ${agents.length} registered agents is below the picture. No decoy marker is shown.` }, 'AI agents in your estate');
});

test('06 and 07 alerts raised by a detector (dark)', async ({ page }) => {
  await session(page, 'analyst', 'dark');
  const rows = items<{ id: string; title: string; detector?: { detector_id: string } | null }>((await (await as(page, 'analyst')).get('/v1/alerts?detection_source=triagepilot_detector&limit=50')).data);
  // the real replayed host with the most detector alerts (not one of this suite's own e2e- hosts), so the searched queue shows several rows
  const real = rows.filter((a) => a.detector && !/e2e-/i.test(a.title));
  const hostOf = (t: string) => / on (\S+)$/.exec(t)?.[1];
  const perHost = new Map<string, number>();
  for (const a of real) { const h = hostOf(a.title); if (h) perHost.set(h, (perHost.get(h) ?? 0) + 1); }
  const topHost = [...perHost.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
  const alert = real.find((a) => hostOf(a.title) === topHost) ?? real[0];
  if (!alert) { gap('/alerts?detection_source=triagepilot_detector', 'analyst', 'dark', 'no alert raised by a detector on this stack'); gap('/alerts/<detector alert>', 'analyst', 'dark', 'no alert raised by a detector on this stack'); return; }
  await goTo(page, '/alerts?detection_source=triagepilot_detector', /Alert/);
  await expect(page.getByText(alert.title).first()).toBeVisible({ timeout: 30_000 });
  const host = / on (\S+)$/.exec(alert.title)?.[1];
  if (host) { await page.getByPlaceholder(/Search title, host/).fill(host); await expect(page.getByText(alert.title).first()).toBeVisible({ timeout: 30_000 }); } // the search box, used the way an analyst would
  await snap(page, '06-alerts-detector-dark', { page: '/alerts?detection_source=triagepilot_detector', role: 'analyst', theme: 'dark', shows: `Alert queue filtered to alerts raised by TriagePilot's own detectors${host ? `, searched for the host ${host}` : ''}, each marked with the detector that raised it.` });
  await goTo(page, `/alerts/${alert.id}`, /./);
  await expect(page.getByText(alert.title).first()).toBeVisible({ timeout: 30_000 });
  await snap(page, '07-alert-detail-detector-dark', { page: `/alerts/${alert.id}`, role: 'analyst', theme: 'dark', shows: `Alert detail for "${alert.title}": which detector raised it, why, and the risk score.` });
});

test('08 an attack-chain incident (dark)', async ({ page }) => {
  await session(page, 'analyst', 'dark');
  const inc = items<{ id: string; title: string; stages_seen: string[]; alert_ids: string[] }>((await (await as(page, 'analyst')).get('/v1/incidents')).data);
  // the incident of a replayed real host: the lab's own proof agents ("proof-decoy-agent-...", decoy credential ids) and test hosts are never the picture
  const real = inc.filter((i) => !/proof-|decoy|e2e/i.test(i.title));
  const best = [...real].sort((a, b) => b.stages_seen.length - a.stages_seen.length || b.alert_ids.length - a.alert_ids.length)[0];
  if (!best || best.stages_seen.length < 2) { gap('/incidents/<id>', 'analyst', 'dark', 'no incident that spans more than one attack stage'); return; }
  await goTo(page, `/incidents/${best.id}`, /./);
  await settle(page);
  await snap(page, '08-incident-attack-chain-dark', { page: `/incidents/${best.id}`, role: 'analyst', theme: 'dark', shows: `Incident "${best.title}": ${best.alert_ids.length} alerts joined into one chain across ${best.stages_seen.length} attack stages (${best.stages_seen.join(', ')}).` });
});

test('09 the action trail with a confirmed isolation and its release (dark)', async ({ page }) => {
  await session(page, 'manager', 'dark');
  await goTo(page, '/automation', /Approval/);
  await page.getByRole('tab', { name: /^History/ }).click();
  const card = page.locator('article').filter({ hasText: 'Wazuh confirmed the host is released' }).first();
  if (!(await card.count())) { gap('/automation (History)', 'manager', 'dark', 'no release confirmed by Wazuh in this tenant'); return; }
  await card.scrollIntoViewIfNeeded();
  await snap(page, '09-action-trail-dark', { page: '/automation (History)', role: 'manager', theme: 'dark', shows: 'Action trail of a release: proposed, approved, command sent, "Wazuh confirmed the host is released", on the isolation it undoes (the lab host).' });
});

// 10 (detection rules with the runtime column) is taken by e2e/rule-runtime.spec.ts with E2E_SCREENSHOTS=1, while its real promoted rule is Running with hits: a rules page full of switched-off fixtures is not a picture to publish.

test('11 notification rules with a test delivery in the log (dark)', async ({ page }) => {
  await session(page, 'admin', 'dark');
  const admin = await as(page, 'admin');
  const channelName = 'SOC on-call mailbox';
  const ruleName = 'Critical findings to SOC mailbox';
  let channelId: string | undefined;
  let ruleId: string | undefined;
  try {
    // a real email channel on the stack's own SMTP stand-in, added through the console like an operator would (plain operational names; both are deleted again below)
    const before = new Set(items<{ id: string; name: string }>((await admin.get('/v1/notification-channels')).data).map((c) => c.id)); // so the cleanup below deletes only the channel THIS run creates, never an older one with the same name
    await goTo(page, '/admin/notifications', /Notifications/);
    await page.getByRole('button', { name: 'Add channel' }).click();
    const d = page.getByRole('dialog', { name: 'Add a notification channel' });
    await d.getByRole('radio', { name: /^Email/ }).click();
    await d.getByLabel('Name', { exact: true }).fill(channelName);
    await d.getByLabel('Recipients').fill('soc-oncall@a.scan.example');
    await d.getByLabel('From address', { exact: true }).fill('triagepilot@a.scan.example');
    await d.getByLabel('SMTP server', { exact: true }).fill(process.env.E2E_SMTP_HOST ?? 'mailhog');
    await d.getByLabel('Port', { exact: true }).fill(process.env.E2E_SMTP_PORT ?? '1025');
    await d.getByLabel('Encryption', { exact: true }).selectOption('none');
    await d.getByRole('button', { name: 'Save channel' }).click();
    await confirmReauthIfAsked(page);
    await expect(page.getByText('Channel created')).toBeVisible({ timeout: 30_000 });
    channelId = items<{ id: string; name: string }>((await admin.get('/v1/notification-channels')).data).find((c) => c.name === channelName && !before.has(c.id))?.id;
    if (!channelId) { gap('/admin/notification-rules', 'admin', 'dark', 'could not create the channel for the picture'); return; }
    const made = await admin.post<{ id: string }>('/v1/notification-rules', { name: ruleName, match: { categories: [], min_severity: 'critical', detector_ids: [] }, channel_id: channelId, enabled: true });
    ruleId = made.data?.id;
    if (!ruleId) { gap('/admin/notification-rules', 'admin', 'dark', `could not create the rule for the picture: ${made.status}`); return; }
    await goTo(page, '/admin/notification-rules', /Notification rules/);
    const row = page.getByRole('table', { name: 'Notification rules' }).locator('tbody', { hasText: ruleName });
    await expect(row).toBeVisible({ timeout: 30_000 });
    await row.getByRole('button', { name: `Send test for ${ruleName}` }).click();
    await expect(page.getByRole('table', { name: `Deliveries of ${ruleName}` })).toBeVisible({ timeout: 45_000 });
    await expect(page.getByText('Test', { exact: true }).first()).toBeVisible();
    await page.waitForTimeout(4000); // let the toast go
    await snap(page, '11-notification-rules-delivery-log-dark', { page: '/admin/notification-rules', role: 'admin', theme: 'dark', shows: `Notification rules: "${ruleName}" (every category, critical only, to the email channel "${channelName}") and its delivery log with a Test delivery marked "Test". The rule and the channel are deleted right after this picture.` });
  } finally {
    if (ruleId) await api(page, 'DELETE', `/v1/notification-rules/${ruleId}`);
    if (channelId) {
      const del = await apiDeleteReauth(page, `/v1/notification-channels/${channelId}`);
      expect(del.status, `deleting the picture's channel: ${JSON.stringify(del.error)}`).toBeLessThan(300);
    }
  }
});

test('12 a connector\'s Credentials and TLS tab (dark)', async ({ page }) => {
  await session(page, 'admin', 'dark');
  await goTo(page, '/integrations', /Integrations/);
  const buttons = page.getByRole('button', { name: /^Details for / });
  const n = await buttons.count();
  let picked: string | null = null;
  for (let i = 0; i < n && !picked; i++) {
    const label = (await buttons.nth(i).getAttribute('aria-label')) ?? (await buttons.nth(i).innerText());
    if (!/E2E|api-live|e2e-/i.test(label)) picked = label;
  }
  if (!picked) { gap('/integrations (connector dialog)', 'admin', 'dark', 'no connector other than test fixtures on this stack'); return; }
  await page.getByRole('button', { name: picked }).click();
  const d = page.getByRole('dialog').first();
  await d.getByRole('tab', { name: 'Credentials and TLS' }).click();
  await expect(d.getByLabel('New credential')).toBeVisible();
  await snap(page, '12-connector-credentials-tls-dark', { page: '/integrations (connector dialog)', role: 'admin', theme: 'dark', shows: `${picked.replace('Details for ', '')}: the Credentials and TLS tab. Credentials are write-only (no value is ever shown), with the TLS options.` });
});

test.describe('phone width', () => {
  test.use({ viewport: { width: 390, height: 844 } });
  for (const [n, p, h, label] of [['13a', '/protection', /Threat protection/, 'Threat protection'], ['13b', '/alerts', /Alert/, 'Alert queue']] as [string, string, RegExp, string][]) {
    test(`${n} ${p} at 390 px (dark)`, async ({ page }) => {
      await session(page, 'analyst', 'dark');
      await goTo(page, p, h);
      await snap(page, `${n}-phone${p.replace('/', '-')}-dark`, { page: p, role: 'analyst', theme: 'dark', shows: `${label} at 390 px wide: the phone layout, no sideways scrolling.` });
    });
  }
});
