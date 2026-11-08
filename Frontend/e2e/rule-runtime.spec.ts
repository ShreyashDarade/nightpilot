import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';
import { maskTestNames } from './support/mask';
import { as, confirmReauthIfAsked, goTo, requireLiveStack, signIn, signOut, type RoleKey } from './support/live';

/**
 * The rule runtime on the live stack, with REAL data: a real SigmaHQ rule and real attack-capture events from the DEV split (support/real_rule_pair.py picks them with the product's own
 * validator, engine and normalizer; nothing is generated). The rule goes through the real import -> test -> two-person promotion; the events go through the real ingest API.
 * Proved: the alert names the rule and its version, the detection-source filter returns it (and "SIEM rule" does not), the rules page shows the rule running and its hits move.
 *
 * Not produced here, so recorded as `unverified`: the noisy flag (needs 200+ evaluated events above the threshold) and a production rule the engine could not load.
 * The rule is switched off at the end through the console's "Disable rule" (soc_manager, reason required), so a run leaves no running rule behind; a `finally` disables it through the API if the
 * test fails half way.
 * A stack whose API has no rule runtime yet skips with an `unverified` note.
 */
requireLiveStack();
test.setTimeout(420_000);
test.use({ trace: 'off' });

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

interface Pair { rule_yaml: string; hits: Record<string, unknown>[]; miss: Record<string, unknown>; capture: string; sigma_path: string; level: string; title: string; alternatives?: Pair[] }
interface Runtime { status: 'active' | 'not_loaded' | 'inactive'; reason: string | null; hits_24h: number; evaluated_24h: number; hit_rate_24h: number | null; last_hit_at: string | null; noisy: boolean; noisy_threshold: number }
interface Rule { id: string; title: string; status: string; version: number; promotion: { requested_by: string } | null; last_test: { passed: boolean } | null; runtime?: Runtime | null; disabled?: { by: string; reason: string; version: number } | null }
interface Alert { id: string; title: string; source: string; detection?: { kind: string; source: string; rule_id: string; sigma_id: string; rule_version: number; rule_title: string; level: string } | null }

function realPair(host: string, stamp: string): Pair | null {
  const py = process.env.E2E_PYTHON ?? [path.join(REPO, '.venv/Scripts/python.exe'), path.join(REPO, '.venv/bin/python')].find((p) => existsSync(p));
  if (!py) return null;
  const out = execFileSync(py, ['-I', path.join(REPO, 'Frontend/e2e/support/real_rule_pair.py'), '--host', host, '--stamp', stamp, '--candidates', '6'], { cwd: REPO, maxBuffer: 64 * 1024 * 1024, timeout: 240_000, encoding: 'utf8' });
  const p = JSON.parse(out) as Pair & { error?: string };  // the first of up to 6 distinct real rules; the live API decides which one matches
  if (p.error) throw new Error(p.error);
  return p;
}

let promotedRuleId: string | undefined;
// Whatever happens, this spec leaves no running rule behind: a rule it promoted is switched off here if the test did not get to do it in the console.
test.afterEach(async ({ page }) => {
  if (!promotedRuleId) return;
  const id = promotedRuleId;
  promotedRuleId = undefined;
  const mgr = await as(page, 'manager' satisfies RoleKey);
  const r = (await mgr.get<Rule>(`/v1/rules/${id}`)).data;
  if (r?.status === 'production') await mgr.post(`/v1/rules/${id}/disable`, { reason: 'e2e cleanup: the rule-runtime spec did not finish' });
});

test('rule runtime: a real promoted SigmaHQ rule fires on real DEV-capture events; the alert shows the rule, the filter returns it, the hit count moves', async ({ page }) => {
  const stamp = Date.now().toString(36);
  const host = `e2e-rr-${stamp}`;
  await page.goto('/login');
  const responder = await as(page, 'responder');
  const manager = await as(page, 'manager');
  const admin = await as(page, 'admin');
  const rules = async () => ((await responder.get<Rule[]>('/v1/rules')).data ?? []);

  const all = await rules();
  if (all.length > 0 && !('runtime' in all[0]!)) { // any rule will do: every rule carries the block once the runtime is there
    test.info().annotations.push({ type: 'unverified', description: "this stack's API has no rule runtime yet (GET /v1/rules carries no 'runtime' block)" });
    test.skip(true, 'no rule runtime on this stack');
  }

  const pair = realPair(host, stamp);
  if (!pair) {
    test.info().annotations.push({ type: 'unverified', description: 'no Python environment for the real-data finder (.venv or E2E_PYTHON)' });
    test.skip(true, 'real-data finder unavailable');
  }
  // 1. the rule: the finder offers several real rules, chosen with the WORKING TREE's engine, which can be newer than what is deployed. A live spec only assumes what is DEPLOYED, so the
  //    live API decides: each candidate is imported as the responder (the author) with its real fixtures and tested; the first one the deployed API matches is the one used. A candidate
  //    that the deployed build does not match stays an unpromoted draft (rules cannot be deleted) and is named as such.
  const candidates = [pair!, ...(pair!.alternatives ?? [])];
  let p: Pair | undefined;
  let rule: Rule | undefined;
  let title = '';
  const refused: string[] = [];
  for (const [i, c] of candidates.entries()) {
    const name = `${c.title} [${process.env.E2E_SCREENSHOTS === '1' ? 'run' : 'e2e rule-runtime'} ${stamp}${i === 0 ? '' : ` candidate ${i + 1}`}]`;
    const yaml = c.rule_yaml.replace(/^id: .+$/m, `id: ${randomUUID()}`).replace(/^title: .+$/m, `title: ${name}`)
      + `
fixtures: ${JSON.stringify([{ name: 'real-match', source: 'wazuh', expect: 'match', event: c.hits[0] }, { name: 'real-no-match', source: 'wazuh', expect: 'no_match', event: c.miss }])}
`;
    const imp = await responder.post<Rule>('/v1/rules', { yaml });
    expect(imp.status, JSON.stringify(imp.error)).toBe(201);
    if (!('runtime' in imp.data!)) {
      test.info().annotations.push({ type: 'unverified', description: "this stack's API has no rule runtime yet" });
      test.skip(true, 'no rule runtime on this stack');
    }
    const t = await responder.post<Rule & { last_test: { passed: boolean; results?: unknown } | null }>(`/v1/rules/${imp.data!.id}/test`);
    expect(t.status, JSON.stringify(t.error)).toBe(200);
    if (t.data!.last_test?.passed) { p = c; rule = imp.data!; title = name; break; }
    refused.push(`${path.basename(c.sigma_path.split(String.fromCharCode(92)).join('/'))}: ${JSON.stringify(t.data!.last_test?.results ?? null)}`);
  }
  expect(p, `the deployed API matched none of ${candidates.length} real rule/event pairs: ${refused.join(' | ')}`).toBeDefined();
  if (refused.length) test.info().annotations.push({ type: 'data', description: `the deployed API did not match ${refused.length} candidate(s) the working tree matched (left as drafts): ${refused.join(' | ')}` });
  test.info().annotations.push({ type: 'data', description: `real rule ${p!.sigma_path} (${p!.level}); real events from the DEV capture ${p!.capture}; matched by the deployed API` });
  const pp = p!;
  const rule2 = rule!;
  expect((await manager.post(`/v1/rules/${rule2.id}/promote`)).status).toBe(200); // the request
  const approved = await admin.post<Rule>(`/v1/rules/${rule2.id}/promote`);
  expect(approved.status, JSON.stringify(approved.error)).toBe(200);
  expect(approved.data!.status).toBe('production');
  promotedRuleId = rule2.id;
  const ruleId = rule2.id;
  const ruleTitle = title;
  const runtime = async () => (await responder.get<Rule>(`/v1/rules/${ruleId}`)).data!.runtime!;
  const before = await runtime();
  expect(before.status, `a promoted rule the engine loaded is active (reason: ${before.reason})`).toBe('active');

  // 2. the real events through the real ingest: two that the rule matches (one host), one it does not
  const ing = await manager.post<{ accepted: number; duplicates: number; rejected: unknown[] }>('/v1/ingest/events', { source: 'wazuh', events: [...pp.hits, pp.miss] });
  expect(ing.status, JSON.stringify(ing.error)).toBeLessThan(300);
  expect(ing.data, JSON.stringify(ing.data)).toMatchObject({ accepted: 3, duplicates: 0, rejected: [] });

  // 3. the alert: raised by the rule, naming it and its version; the filter returns it, "SIEM rule" does not
  let alert: Alert | undefined;
  await expect.poll(async () => {
    const rows = (await manager.get<Alert[]>(`/v1/alerts?detection_source=triagepilot_rule&q=${encodeURIComponent(host)}&limit=200`)).data ?? [];
    alert = rows.find((a) => a.detection?.rule_id === ruleId);
    return alert ? 'found' : 'none';
  }, { timeout: 90_000, intervals: [2_000] }).toBe('found');
  expect(alert!.detection).toMatchObject({ kind: 'sigma', source: 'triagepilot_rule', rule_id: ruleId, rule_title: ruleTitle });
  expect(alert!.detection!.rule_version).toBeGreaterThanOrEqual(1);
  const siem = (await manager.get<Alert[]>(`/v1/alerts?detection_source=siem&q=${encodeURIComponent(host)}&limit=200`)).data ?? [];
  expect(siem.find((a) => a.id === alert!.id), 'the rule alert is not a SIEM alert').toBeUndefined();
  expect((await manager.get(`/v1/alerts?detection_source=nonsense`)).status, 'an unknown detection_source is refused').toBe(422);

  // 4. the hit count moved: the two matching events counted, the non-matching one only evaluated
  await expect.poll(async () => (await runtime()).hits_24h, { timeout: 30_000, intervals: [1_000] }).toBeGreaterThanOrEqual(before.hits_24h + 2);
  const after = await runtime();
  expect(after.evaluated_24h).toBeGreaterThanOrEqual(before.evaluated_24h + 3);
  expect(after.last_hit_at).toBeTruthy();
  expect(after.hit_rate_24h).not.toBeNull();
  expect(after.noisy, 'two hits in a handful of events is below the 200-event floor of the hit-rate guard').toBe(false);

  // 5. the console, as an analyst
  await signIn(page, 'analyst');
  await goTo(page, `/alerts?detection_source=triagepilot_rule&q=${encodeURIComponent(host)}`, /Alert queue/);
  const row = page.getByRole('table', { name: 'Alerts' }).getByRole('row').filter({ hasText: host });
  await expect(row.first()).toBeVisible({ timeout: 30_000 });
  await expect(row.first().getByText('TriagePilot rule')).toBeVisible();
  await page.getByLabel('Detection source').selectOption('siem');
  // "SIEM rule" keeps the alerts the SIEM itself raised on this host (the source alert is unchanged) and drops the one this rule raised, whose title is the rule's
  await expect(page.getByRole('table', { name: 'Alerts' }).getByRole('row').filter({ hasText: ruleTitle })).toHaveCount(0, { timeout: 30_000 });

  await page.goto(`/alerts/${alert!.id}`);
  const by = page.getByTestId('detected-by');
  await expect(by).toBeVisible({ timeout: 30_000 });
  await expect(by).toContainText(`Detected by rule ${ruleTitle}`);
  await expect(by).toContainText(`(v${alert!.detection!.rule_version})`);
  await by.getByRole('link', { name: ruleTitle }).click();
  const dlg = page.getByRole('dialog', { name: ruleTitle });
  await expect(dlg).toBeVisible({ timeout: 30_000 });
  await expect(dlg.getByTestId('rule-runtime').getByText('Running')).toBeVisible();
  await expect(dlg.getByTestId('rule-hits')).toContainText(/[\d,]+ hits? in [\d,]+ events?/);
  await page.keyboard.press('Escape');

  await goTo(page, '/rules', /Detection rules/);
  const rrow = page.getByRole('table', { name: 'Detection rules' }).getByRole('row').filter({ hasText: ruleTitle });
  await expect(rrow.getByText('Running')).toBeVisible();
  await expect(rrow.getByTestId('rule-hits')).toContainText(new RegExp(`${after.hits_24h.toLocaleString('en-US')} hits? in`));
  if (process.env.E2E_SCREENSHOTS === '1') { // opt-in README picture: the rules page while the real rule is Running with its hits (the rule is switched off right after, below)
    const shots = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../docs/audit/scratch/f/shots');
    mkdirSync(shots, { recursive: true });
    await rrow.scrollIntoViewIfNeeded();
    await page.evaluate(() => window.scrollTo(0, Math.max(0, (document.querySelector('table[aria-label="Detection rules"] tbody tr')?.getBoundingClientRect().top ?? 0) + window.scrollY - 200)));
    await page.waitForTimeout(1200);
    // only the Running rule is shown: the switched-off copies that earlier runs of this spec left (they cannot be deleted) are hidden, as a filter would hide them
    await page.evaluate(() => document.querySelectorAll('table[aria-label="Detection rules"] tbody tr').forEach((tr) => { if (!/Running/.test(tr.textContent ?? '')) (tr as HTMLElement).style.display = 'none'; }));
    const masked = await maskTestNames(page); // the rule's own "[run ...]" suffix and rows of earlier test runs are blurred; the Running state and the hit counts are untouched
    await page.screenshot({ path: path.join(shots, '10-rules-runtime-running-dark.png') });
    test.info().annotations.push({ type: 'note', description: `picture 10: ${masked} test-run name(s) blurred` });
    writeFileSync(path.join(shots, '10-rules-runtime-running-dark.txt'), `Detection rules with the runtime column while a real promoted SigmaHQ rule is Running: ${after.hits_24h} hits in ${after.evaluated_24h} events evaluated (real DEV-capture events through the real ingest); the rule is switched off right after the picture.
`);
  }

  // 6. the SOC manager switches the rule off in the console: a reason is required, the status becomes Disabled, the runtime stops evaluating it, the stored alert keeps its rule reference
  await signOut(page);
  await signIn(page, 'manager');
  await goTo(page, '/rules', /Detection rules/);
  await page.getByRole('button', { name: ruleTitle }).click();
  const detail = page.getByRole('dialog', { name: ruleTitle });
  await detail.getByRole('button', { name: 'Disable rule' }).click();
  const confirm = page.getByRole('dialog', { name: `Disable ${ruleTitle}?` });
  await confirm.getByRole('button', { name: 'Disable rule' }).click();
  await expect(confirm.getByText(/at least 10 characters/)).toBeVisible(); // no reason, no request
  const reason = 'e2e: switched off after the run, the rule is only a test of the runtime';
  await confirm.getByLabel('Reason').fill(reason);
  await confirm.getByRole('button', { name: 'Disable rule' }).click();
  await confirmReauthIfAsked(page); // only if the API asks for a fresh password check
  await expect(page.getByText('Rule switched off')).toBeVisible({ timeout: 30_000 });
  const off = (await responder.get<Rule>(`/v1/rules/${ruleId}`)).data!;
  expect(off.status).toBe('disabled');
  expect(off.disabled).toMatchObject({ reason });
  expect(off.runtime!.status, 'a switched-off rule is not evaluated').toBe('inactive');
  await expect(detail.getByTestId('rule-disabled')).toContainText(reason);
  expect((await manager.get<Alert>(`/v1/alerts/${alert!.id}`)).data!.detection?.rule_id, 'the stored alert keeps its rule').toBe(ruleId);
  promotedRuleId = undefined;

  test.info().annotations.push({ type: 'unverified', description: 'the noisy flag (needs 200+ evaluated events with a hit rate above the threshold) and a promoted rule the engine could not load were not produced on this stack; their wording is unit-tested only' });
});
