import { expect, test } from '@playwright/test';
import { as, confirmReauthIfAsked, goTo, requireLiveStack, signIn, skipIfMissing } from './support/live';

/**
 * Threat protection against the LIVE stack and the real detectors: the hub, a page per category, the detector settings (admin) and the findings with their evidence.
 * Every number and every state the console shows is compared with what the API returns; nothing is faked or intercepted. A condition the stack does not have (no finding of a
 * category, a detector without tunable settings) is recorded as `unverified`, never invented.
 */
requireLiveStack();
test.setTimeout(240_000);
test.use({ trace: 'off' });

type Category = 'intrusion' | 'implant' | 'supply_chain' | 'ai_agent';
const TITLES: Record<Category, string> = { intrusion: 'Intrusion', implant: 'Remote access trojan', supply_chain: 'Malicious code from a repository', ai_agent: 'Rogue AI agents' };
const unverified = (why: string) => test.info().annotations.push({ type: 'unverified', description: why });
const list = <T,>(d: unknown): T[] => {
  const x = d as { items?: T[] } | T[] | null;
  return Array.isArray(x) ? x : x?.items ?? [];
};

interface Summary { categories: { category: Category; detectors_total: number; detectors_enabled: number; findings_24h: number; findings_7d: number; last_finding_at: string | null; proof: { proven: number; not_yet_proven: number } }[] }
interface Detector { id: string; category: Category; title: string; version: string; enabled: boolean; config: Record<string, unknown>; config_schema: { properties?: Record<string, { type?: string; minimum?: number; maximum?: number }> } | null; proof_state: string; proof_note: string }
interface Finding { id: string; detector_id: string; severity: string; title: string; explanation: string; evidence_event_ids: string[]; alert_id: string | null; category: Category }

test('hub: the four cards show exactly what the API reports, with honest proof and gaps', async ({ page }) => {
  await signIn(page, 'analyst');
  const analyst = await as(page, 'analyst');
  const sum = await analyst.get<Summary>('/v1/protection/summary');
  skipIfMissing(sum, 'GET /v1/protection/summary');
  expect(sum.status, JSON.stringify(sum.error)).toBe(200);
  await goTo(page, '/protection', /Threat protection/);
  for (const c of sum.data!.categories) {
    const card = page.locator(`article[data-category="${c.category}"]`);
    await expect(card.getByRole('heading', { name: TITLES[c.category] })).toBeVisible();
    // the card polls every 30 s and the API's counts move when a detector raises a finding: compare with a fresh read each try instead of the first one
    await expect(async () => {
      const fresh = (await analyst.get<Summary>('/v1/protection/summary')).data!.categories.find((x) => x.category === c.category)!;
      await expect(card.getByTestId(`f24-${c.category}`)).toHaveText(String(fresh.findings_24h), { timeout: 5_000 });
      await expect(card.getByTestId(`f7-${c.category}`)).toHaveText(String(fresh.findings_7d), { timeout: 5_000 });
    }).toPass({ timeout: 60_000, intervals: [2_000] });
    await expect(card.getByText(`${c.detectors_enabled} of ${c.detectors_total} detector`)).toBeVisible();
    const state = c.detectors_total === 0 ? 'No detectors' : c.detectors_enabled === 0 ? 'Off' : c.detectors_enabled < c.detectors_total ? 'Partly on' : 'On';
    await expect(card.getByText(state, { exact: true }).first()).toBeVisible();
    // proof is only claimed for a category whose detectors are ALL proven; otherwise the card says "not yet proven" and a note explains what a quiet week means
    const allProven = c.proof.proven > 0 && c.proof.not_yet_proven === 0;
    await expect(card.getByText(allProven ? 'Proven on real data' : 'Active, not yet proven', { exact: true })).toBeVisible();
    const note = card.getByRole('note');
    if (c.proof.not_yet_proven > 0 || state !== 'On') await expect(note).toBeVisible();
    else await expect(note).toHaveCount(0);
  }
  await expect(page.getByTestId('hub-total')).toContainText(`${sum.data!.categories.reduce((n, c) => n + c.detectors_enabled, 0)} of ${sum.data!.categories.reduce((n, c) => n + c.detectors_total, 0)} detectors on`);
  // the help panel opens from the keyboard-reachable summary and says what "proven on real data" does and does not mean
  const help = page.getByTestId('how-detection-works');
  await help.getByText('How detection works').click();
  await expect(help.getByText('does not mean a false-alarm rate has been measured in production', { exact: false })).toBeVisible();
  await expect(help.getByText('15 minutes', { exact: false })).toBeVisible();
  // the card links to its page
  await page.locator('article[data-category="intrusion"]').getByRole('link', { name: 'See findings and settings' }).click();
  await expect(page).toHaveURL(/\/protection\/intrusion$/);
  await expect(page.getByRole('heading', { name: 'Intrusion', level: 1 })).toBeVisible();
});

test('overview: the "What TriagePilot protects" entry point reaches each category', async ({ page }) => {
  await signIn(page, 'analyst');
  skipIfMissing(await (await as(page, 'analyst')).get('/v1/protection/summary'), 'GET /v1/protection/summary');
  await goTo(page, '/', /Overview/);
  const strip = page.getByRole('list', { name: 'Protection by kind of attack' });
  await expect(strip.getByRole('link')).toHaveCount(4);
  await strip.getByRole('link', { name: /Remote access trojan/ }).click();
  await expect(page).toHaveURL(/\/protection\/implant$/);
  await page.getByRole('navigation', { name: /primary/i }).getByRole('link', { name: 'Threat protection' }).first().click().catch(() => undefined);
});

for (const category of Object.keys(TITLES) as Category[]) {
  test(`category ${category}: detectors listed as the API has them, proof and settings access`, async ({ page }) => {
    await signIn(page, 'analyst');
    const analyst = await as(page, 'analyst');
    const dets = await analyst.get<{ items: Detector[] }>(`/v1/detectors?category=${category}`);
    skipIfMissing(dets, 'GET /v1/detectors');
    expect(dets.status, JSON.stringify(dets.error)).toBe(200);
    const items = list<Detector>(dets.data);
    await goTo(page, `/protection/${category}`, new RegExp(TITLES[category]));
    await page.getByRole('tab', { name: /^Detectors/ }).click();
    const cards = page.locator('article[data-detector-id]');
    await expect(cards).toHaveCount(items.length);
    for (const d of items) {
      const card = page.locator(`article[data-detector-id="${d.id}"]`);
      await expect(card.getByRole('heading', { name: d.title })).toBeVisible();
      await expect(card).toHaveAttribute('data-enabled', d.enabled ? 'true' : 'false');
      await expect(card.getByText(d.proof_state === 'proven_real_data' ? 'Proven on real data' : 'Active, not yet proven', { exact: true })).toBeVisible();
      // an analyst can read but not change
      await expect(card.getByRole('button', { name: /Turn (on|off)/ })).toBeDisabled();
      await expect(card.getByRole('button', { name: 'Settings' })).toBeDisabled();
    }
    if (items.length === 0) unverified(`the API lists no detector for ${category}`);
  });
}

test('findings: the explanation, the evidence and the link to the alert are what the API holds', async ({ page }) => {
  await signIn(page, 'analyst');
  const analyst = await as(page, 'analyst');
  const all = await analyst.get<{ items: Finding[] }>('/v1/findings');
  skipIfMissing(all, 'GET /v1/findings');
  const f = list<Finding>(all.data)[0];
  if (!f) {
    unverified('no finding exists on this stack yet: the findings list, its explanation and its evidence were not exercised');
    await goTo(page, '/protection/intrusion', /Intrusion/);
    await expect(page.getByText('No findings')).toBeVisible();
    return;
  }
  await goTo(page, `/protection/${f.category}`, new RegExp(TITLES[f.category]));
  const row = page.locator(`li[data-finding-id="${f.id}"]`);
  await expect(row).toBeVisible({ timeout: 30_000 });
  await row.getByRole('button').first().click();
  await expect(row.getByText(f.explanation)).toBeVisible();
  await expect(row.getByRole('heading', { name: `Events behind it (${f.evidence_event_ids.length})` })).toBeVisible();
  if (f.alert_id) {
    await row.getByRole('link', { name: 'Open the alert' }).click();
    await expect(page).toHaveURL(new RegExp(`/alerts/${f.alert_id}$`));
  } else await expect(row.getByText('No alert was raised for this finding.')).toBeVisible();
});

test('alerts raised by a detector are marked, filterable and explained', async ({ page }) => {
  await signIn(page, 'analyst');
  const analyst = await as(page, 'analyst');
  const r = await analyst.get<{ id: string; detector?: { detector_id: string; category: Category; explanation: string } | null }[]>('/v1/alerts?detection_source=triagepilot_detector&limit=20');
  expect(r.status, JSON.stringify(r.error)).toBeLessThan(500);
  const a = (r.data ?? []).find((x) => x.detector);
  if (r.status !== 200 || !a) {
    unverified('no alert raised by a detector exists on this stack: the marker, the filter and the explanation line were not exercised');
    return;
  }
  await page.goto(`/alerts/${a.id}`);
  const by = page.getByTestId('detected-by-detector');
  await expect(by).toBeVisible({ timeout: 30_000 });
  await expect(by).toContainText(a.detector!.detector_id);
  await expect(by).toContainText(a.detector!.explanation);
  await by.getByRole('link', { name: 'See this category' }).click();
  await expect(page).toHaveURL(new RegExp(`/protection/${a.detector!.category}$`));
  await goTo(page, '/alerts?detection_source=triagepilot_detector', /Alert queue/);
  await expect(page.getByRole('table', { name: 'Alerts' }).getByText('TriagePilot detector').first()).toBeVisible({ timeout: 30_000 });
});

test('admin: turn a detector off and on, and change a threshold, with a reason; the API and the audit log agree', async ({ page }) => {
  await signIn(page, 'admin');
  const admin = await as(page, 'admin');
  const dets = await admin.get<{ items: Detector[] }>('/v1/detectors');
  skipIfMissing(dets, 'GET /v1/detectors');
  const items = list<Detector>(dets.data);
  const d = items[0];
  if (!d) {
    unverified('the API lists no detector');
    return;
  }
  const reasonOn = 'e2e: switching a detector off and on again to check the settings page';
  let toggled = false;
  try {
    await goTo(page, `/protection/${d.category}`, new RegExp(TITLES[d.category]));
    await page.getByRole('tab', { name: /^Detectors/ }).click();
    const card = page.locator(`article[data-detector-id="${d.id}"]`);
    await card.getByRole('button', { name: d.enabled ? 'Turn off' : 'Turn on' }).click();
    const dlg = page.getByRole('dialog', { name: new RegExp(`${d.enabled ? 'Turn off' : 'Turn on'} `) });
    await dlg.getByRole('button', { name: d.enabled ? 'Turn off' : 'Turn on' }).click();
    await expect(dlg.getByText(/at least 10 characters/)).toBeVisible(); // no reason, no request
    await dlg.getByLabel('Reason').fill(reasonOn);
    await dlg.getByRole('button', { name: d.enabled ? 'Turn off' : 'Turn on' }).click();
    await confirmReauthIfAsked(page);
    toggled = true;
    await expect(card).toHaveAttribute('data-enabled', d.enabled ? 'false' : 'true', { timeout: 30_000 });
    expect((await admin.get<Detector>(`/v1/detectors/${d.id}`)).data!.enabled).toBe(!d.enabled);
    const audit = await admin.get<{ action: string }[]>(`/v1/audit-events?limit=50&resource=${encodeURIComponent(`detector:${d.id}`)}`);
    if (audit.status === 200) expect(JSON.stringify(audit.data)).toMatch(/detector/);
  } finally {
    if (toggled) await admin.patch(`/v1/detectors/${d.id}`, { enabled: d.enabled, reason: 'e2e cleanup: restoring the detector to its previous state' });
  }
  expect((await admin.get<Detector>(`/v1/detectors/${d.id}`)).data!.enabled, 'the detector is back as it was').toBe(d.enabled);

  // a threshold: the first integer property of any detector's schema
  const tunable = items.find((x) => Object.values(x.config_schema?.properties ?? {}).some((p) => p.type === 'integer'));
  if (!tunable) {
    unverified('no detector has an integer setting on this stack: the settings form was not exercised');
    return;
  }
  const [prop, spec] = Object.entries(tunable.config_schema!.properties!).find(([, p]) => p.type === 'integer')!;
  const old = Number(tunable.config[prop]);
  const next = spec.maximum !== undefined && old + 1 > spec.maximum ? old - 1 : old + 1;
  try {
    await goTo(page, `/protection/${tunable.category}`, new RegExp(TITLES[tunable.category]));
    await page.getByRole('tab', { name: /^Detectors/ }).click();
    await page.locator(`article[data-detector-id="${tunable.id}"]`).getByRole('button', { name: 'Settings' }).click();
    const dlg = page.getByRole('dialog', { name: `Settings: ${tunable.title}` });
    const input = dlg.locator('input').first();
    await dlg.getByLabel('Reason').fill('e2e: changing one threshold by one to check the settings form');
    await dlg.getByRole('button', { name: 'Save settings' }).click();
    await expect(dlg.getByText('Nothing was changed.')).toBeVisible(); // unchanged values send nothing
    await input.fill(String(next));
    await dlg.getByRole('button', { name: 'Save settings' }).click();
    await expect(page.getByText('Settings saved')).toBeVisible({ timeout: 30_000 });
    expect((await admin.get<Detector>(`/v1/detectors/${tunable.id}`)).data!.config[prop]).toBe(next);
  } finally {
    await admin.patch(`/v1/detectors/${tunable.id}`, { config: { [prop]: old }, reason: 'e2e cleanup: restoring the threshold to its previous value' });
  }
  expect((await admin.get<Detector>(`/v1/detectors/${tunable.id}`)).data!.config[prop], 'the threshold is back as it was').toBe(old);
});
