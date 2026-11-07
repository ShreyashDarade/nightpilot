import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test, type Page } from '@playwright/test';
import { api, as, goTo, requireLiveStack, reauthPassword, signIn } from './support/live';

/**
 * Isolate a real lab host through the console, then release it, against the LIVE stack. OPT IN (E2E_RELEASE_HOST=<Wazuh agent name>): it really isolates that host's firewall
 * (the lab agent container named by the stack's operator) and releases it again in the same test. Nothing is stubbed.
 *
 * The proposal of the isolation goes through the API as the responder (the console only proposes from an AI finding); approval, execution, the trail and the release go through the console:
 * manager approves and executes, "Wazuh confirmed the agent ran it" is awaited, the responder proposes "Release host", the manager approves and executes it, and
 * "Wazuh confirmed the host is released" is awaited. A step the stack cannot do (no open case, no Wazuh connector, the executor refuses, no confirmation) is recorded `unverified` with the API's own words.
 * The last step always tries to leave the host released; if it cannot, the test fails loudly and names the host.
 */
requireLiveStack();
test.setTimeout(900_000);
test.use({ trace: 'off' });

const unverified = (description: string) => test.info().annotations.push({ type: 'unverified', description });
const SHOTS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../docs/audit/scratch/f/shots');

interface Act { id: string; status: string; action_type: string; target: string; case_id: string; parent_action_id?: string | null; result?: { confirmed?: boolean; status?: string; error?: string; detail?: string; released_by_action_id?: string | null } | null }

async function hold(page: Page, button: ReturnType<Page['getByRole']>, ms: number) {
  await button.scrollIntoViewIfNeeded();
  await button.focus();
  await page.keyboard.down(' ');
  await page.waitForTimeout(ms);
  await page.keyboard.up(' ');
}

/** The manager approves and then executes one action card in the console (re-authenticating if policy asks). */
async function approveAndExecute(page: Page, id: string, why: string) {
  await page.goto('/automation');
  const card = page.locator('article').filter({ hasText: id }).first();
  await expect(card).toBeVisible({ timeout: 30_000 });
  await card.getByLabel(/Decision rationale/).fill(why);
  await hold(page, card.getByRole('button', { name: /Hold to approve/ }), 1700);
  const reauth = page.getByRole('dialog', { name: 'Confirm your password' });
  const approved = page.getByText('Approved — ready to execute');
  await expect(reauth.or(approved).first()).toBeVisible({ timeout: 20_000 });
  if (await reauth.isVisible()) {
    await reauth.getByRole('textbox', { name: 'Password' }).fill(reauthPassword());
    await reauth.getByRole('button', { name: 'Confirm' }).click();
  }
  await expect(page.getByText('Approved — ready to execute').first()).toBeVisible({ timeout: 20_000 });
  await hold(page, card.getByRole('button', { name: /Hold to execute/ }), 1700);
  return page.getByText(/Action executed|Action sent|Action failed|Execution blocked/).first();
}

test('isolate a real lab host through the console, wait for Wazuh to confirm, then release it and wait for Wazuh to confirm the release', async ({ page }) => {
  const host = process.env.E2E_RELEASE_HOST;
  if (!host) {
    unverified('opt-in (E2E_RELEASE_HOST=<Wazuh agent name of the lab host>): it really isolates that host, so it runs only when the stack operator has named a lab agent');
    test.skip(true, 'no lab agent named (E2E_RELEASE_HOST not set)');
  }
  await page.goto('/login');
  const responder = await as(page, 'responder');
  const manager = await as(page, 'manager');

  const actOf = async (id: string) => ((await manager.get<Act[]>('/v1/action-requests?limit=200')).data ?? []).find((x) => x.id === id);
  const resumeId = process.env.E2E_RELEASE_RESUME; // an isolation of this host that is already confirmed: only the release is run (after an earlier run stopped half way)
  let isoId = resumeId ?? '';
  if (!resumeId) {
    const cases = (await responder.get<{ id: string; status: string }[]>('/v1/cases?limit=50')).data ?? [];
    const open = cases.find((c) => ['open', 'in_progress'].includes(c.status));
    if (!open) { unverified('no open case in this tenant to attach the isolation request to'); test.skip(true, 'no open case'); }

    // a disruptive action must cite REAL evidence of this tenant: take ids that earlier alerts or actions already cite, and keep only those the evidence route really returns
    const cited = new Set<string>();
    for (const a of (await responder.get<{ evidence_ids?: string[] }[]>('/v1/alerts?limit=100')).data ?? []) for (const id of a.evidence_ids ?? []) cited.add(id);
    for (const a of (await responder.get<{ evidence_ids?: string[] }[]>('/v1/action-requests?limit=200')).data ?? []) for (const id of a.evidence_ids ?? []) cited.add(id);
    const evidence: string[] = [];
    for (const id of cited) {
      if ((await responder.get(`/v1/evidence/${id}`)).status === 200) evidence.push(id);
      if (evidence.length >= 2) break;
    }
    if (evidence.length === 0) { unverified('this tenant has no real evidence to cite (no alert or action carries an evidence id the evidence route returns), and the API requires evidence for a disruptive action'); test.skip(true, 'no real evidence to cite'); }

    const proposed = await responder.post<Act>(`/v1/cases/${open!.id}/action-requests`, {
      action_type: 'isolate_host', target: host, risk_level: 'high', evidence_ids: evidence,
      rationale: 'E2E live proof on the lab agent: isolate it, wait for Wazuh to confirm, then release it again.',
      expected_effect: `${host} loses network access until released.`, rollback: 'Release the host again.',
    });
    if (proposed.status >= 400) { unverified(`the API refused the isolation proposal for ${host}: ${proposed.status} ${JSON.stringify(proposed.error)}`); test.skip(true, 'proposal refused'); }
    isoId = proposed.data!.id;
  }
  let isolated = !!resumeId; // a resumed isolation is already on the host
  let released = false;
  // the trail on the History tab: sent, then confirmed by Wazuh
  const confirmed = async (id: string, text: string) => {
    await expect.poll(async () => {
      await page.goto('/automation');
      await page.getByRole('tab', { name: /^History/ }).click();
      const card = page.locator('article').filter({ hasText: id }).first();
      return (await card.innerText().catch(() => '')).includes(text) ? 'yes' : 'not yet';
    }, { timeout: 180_000, intervals: [5_000], message: `the trail of ${id} should say "${text}"` }).toBe('yes');
  };
  try {
    await signIn(page, 'manager');
    if (!resumeId) {
      const outcome = await approveAndExecute(page, isoId, 'E2E: lab host, isolation is intended and will be released in this test.');
      await expect(outcome).toBeVisible({ timeout: 30_000 });
      if ((await outcome.innerText()).includes('Execution blocked')) {
        const said = (await page.getByText(/the action remains approved|no matching Wazuh agent|Wazuh agent is not active|no active response connector|Wazuh manager/i).first().innerText().catch(() => 'no message')).replace(/\s+/g, ' ').slice(0, 300);
        unverified(`the executor refused to isolate ${host} (API said: "${said}"); nothing was isolated, so there is nothing to release`);
        return;
      }
      isolated = true;
    }
    await confirmed(isoId, 'Wazuh confirmed the agent ran it');
    const afterIso = await actOf(isoId);
    expect(afterIso?.result?.confirmed, JSON.stringify(afterIso?.result)).toBe(true);
    mkdirSync(SHOTS, { recursive: true });
    await page.locator('article').filter({ hasText: isoId }).first().screenshot({ path: path.join(SHOTS, 'release-host-1-isolated.png') });

    // release: the responder proposes it in the console from the confirmed isolation, the manager approves and executes
    const findRelease = async () => ((await responder.get<Act[]>('/v1/action-requests?limit=200')).data ?? []).find((a) => a.action_type === 'release_host' && a.parent_action_id === isoId);
    let rel = await findRelease(); // a resumed run may already have proposed it
    if (!rel) {
      await page.evaluate(() => localStorage.clear());
      await signIn(page, 'responder');
      await page.goto('/automation');
      await page.getByRole('tab', { name: /^History/ }).click();
      const isoCard = page.locator('article').filter({ hasText: isoId }).first();
      await isoCard.getByRole('button', { name: 'Release host' }).click();
      const dlg = page.getByRole('dialog', { name: `Release ${host}?` });
      await dlg.getByLabel('Why is it safe to release this host?').fill('E2E live proof: this lab host is meant to be reconnected right after the isolation was confirmed.');
      await dlg.getByRole('button', { name: 'Propose release' }).click();
      await expect(page.getByText('Release proposed').first()).toBeVisible();
      await expect.poll(async () => (await findRelease())?.id ?? '', { timeout: 30_000, intervals: [1_000], message: 'the proposed release shows in the action list' }).not.toBe('');
      rel = await findRelease();
    }
    expect(rel, 'the release is linked to the isolation it undoes').toBeTruthy();

    await page.evaluate(() => localStorage.clear());
    await signIn(page, 'manager');
    const out2 = await approveAndExecute(page, rel!.id, 'E2E: releasing the lab host after the confirmed isolation.');
    await expect(out2).toBeVisible({ timeout: 30_000 });
    await confirmed(rel!.id, 'Wazuh confirmed the host is released');
    released = true;
    const finalIso = await actOf(isoId);
    expect(finalIso?.result?.released_by_action_id, 'the isolation points at its release').toBe(rel!.id);
    await page.locator('article').filter({ hasText: rel!.id }).first().screenshot({ path: path.join(SHOTS, 'release-host-2-released.png') });
  } catch (e) {
    if (isolated && !released) {
      throw new Error(`THE LAB HOST ${host} MAY STILL BE ISOLATED (isolation action ${isoId}; resume with E2E_RELEASE_RESUME=${isoId}; tell lane OPS, the chain TP_ISOLATE can be checked in the agent container). The test stopped with: ${e instanceof Error ? e.message : String(e)}`);
    }
    throw e;
  }
});

void api; void goTo;
