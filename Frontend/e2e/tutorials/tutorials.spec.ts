import { expect, test, type Page } from '@playwright/test';
import { api, as, requireLiveStack, type RoleKey } from '../support/live';
import { SLOW_MO, tutorialTest, type Rec } from './support/recorder';

test.use({ launchOptions: { slowMo: SLOW_MO }, trace: 'off' });

/**
 * The 16 recorded tutorials (one per feature of src/lib/domain/tutorials.ts), OPT IN with E2E_TUTORIALS=1 (see support/recorder.ts for what is recorded and what never is).
 * Every flow works on the REAL data of the scan tenant. Nothing permanent is created except where the tutorial is about creating it and the flow removes it again (notification rule);
 * a step that would create something permanent (a task, an agent, a connector, a user, a licence) is shown up to its Save button and cancelled, and the caption says so. A step that depends on
 * what the stack holds (an alert with an investigation, a connector, a case) is done when the data is there and recorded as unverified when it is not: it is never faked.
 */
requireLiveStack();

const go = async (page: Page, to: string) => {
  await page.goto(to);
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 60_000 });
  await page.waitForLoadState('networkidle', { timeout: 20_000 }).catch(() => undefined);
};
const scrollTo = async (_page: Page, target: ReturnType<Page['locator']>) => { await target.first().scrollIntoViewIfNeeded(); };
const api2 = async <T,>(page: Page, role: RoleKey, url: string): Promise<T | null> => (await (await as(page, role)).get<T>(url)).data;

/** Records made by earlier automated test runs on this tenant (names with e2e or "load test"): a recording picks a real record when one exists, never one of these. */
const testish = (s: unknown) => /e2e|load test/i.test(String(s ?? ''));

/** Cancel whatever dialog is open (the flow showed a form and does not save it). */
const cancelDialog = async (page: Page) => {
  const d = page.getByRole('dialog').last();
  const cancel = d.getByRole('button', { name: 'Cancel' });
  if (await cancel.count()) await cancel.click(); else await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
};

tutorialTest('triage-alert', 'analyst', async (t: Rec) => {
  const { page } = t;
  const alerts = (await api2<{ id: string; title: string; primary_entity?: { value: string } | null }[]>(page, 'analyst', '/v1/alerts?limit=100')) ?? [];
  const real = alerts.find((a) => a.primary_entity?.value && !testish(a.primary_entity.value) && !testish(a.title));
  const host = real?.primary_entity?.value ?? '';
  await t.step(0, async () => {
    await go(page, '/alerts');
    if (host) await page.getByPlaceholder(/Search title, host/).fill(host);
    await t.pause();
  });
  await t.step(1, async () => {
    await go(page, '/alerts');
    const ok = await t.optional('the Detection source dropdown', async () => { await page.getByLabel('Detection source').selectOption({ label: 'TriagePilot detector' }); });
    if (!ok) await go(page, '/alerts?detection_source=triagepilot_detector');
    await t.pause(2500);
  });
  await t.step(2, async () => {
    await go(page, '/alerts');
    if (real) await page.locator(`a[href="/alerts/${real.id}"]`).first().click().catch(() => go(page, `/alerts/${real.id}`));
    else await page.locator('a[href^="/alerts/"]').first().click();
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible();
    await t.pause();
  });
  await t.step(3, async () => {
    await scrollTo(page, page.getByLabel('Score components'));
    await t.pause(2000);
    await scrollTo(page, page.getByLabel('Evidence views'));
    await t.pause(2000);
  });
  await t.step(4, async () => { await scrollTo(page, page.getByLabel('Alert status')); await t.pause(2500); }, 'shown, not changed');
});

tutorialTest('ai-investigation', 'analyst', async (t) => {
  const { page } = t;
  const runs = (await api2<{ id: string; alert_id: string }[]>(page, 'analyst', '/v1/investigations?limit=20')) ?? [];
  // the first run whose alert is a real one (not an alert of an earlier test run), else the first run
  let run = runs[0];
  for (const r of runs.slice(0, 15)) {
    const al = await api2<{ title?: string; primary_entity?: { value?: string } | null }>(page, 'analyst', `/v1/alerts/${r.alert_id}`);
    if (al && !testish(al.title) && !testish(al.primary_entity?.value)) { run = r; break; }
  }
  if (!run) { await t.optional('no investigation run exists on this stack, so there was nothing to open', async () => { throw new Error('no run'); }); return; }
  await t.step(0, async () => { await go(page, `/alerts/${run.alert_id}`); await scrollTo(page, page.getByText(/investigation/i)); await t.pause(2500); }, 'an existing run is opened: no new AI call is made');
  await t.step(1, async () => { await go(page, `/investigations/${run.id}`); await t.pause(2500); });
  await t.step(2, async () => {
    await t.optional('citations', async () => { await page.getByRole('link', { name: /evidence|ev_|citation/i }).first().hover(); });
    await page.mouse.wheel(0, 600);
    await t.pause(2500);
  });
  await t.step(3, async () => { await t.optional('the verdict control', async () => { await scrollTo(page, page.getByLabel('Rating')); }); await t.pause(2000); }, 'shown, not saved');
});

tutorialTest('cases', 'manager', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/cases'); await t.pause(2500); });
  await t.step(1, async () => {
    const cases = (await api2<{ id: string; title: string }[]>(page, 'manager', '/v1/cases?limit=100')) ?? [];
    const pick = cases.find((c) => !testish(c.title)) ?? cases[0];
    if (!pick) throw new Error('this stack has no case to open');
    await go(page, `/cases/${pick.id}`);
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible();
    await t.pause(2500);
  });
  await t.step(2, async () => {
    await t.optional('the task dialog', async () => {
      await page.getByRole('button', { name: /Task/ }).first().click();
      await page.getByPlaceholder(/Collect EDR triage package/).fill('Collect the process list from the affected host');
      await t.pause(2500);
      await cancelDialog(page);
    });
  }, 'shown, not saved');
  await t.step(3, async () => {
    await t.optional('the status dialog', async () => {
      await page.getByRole('button', { name: /Update status|Reopen/ }).first().click();
      await t.optional('the Closed option', async () => { await page.getByRole('dialog').getByLabel('Status').selectOption({ label: 'Closed' }); });
      await t.pause(3000);
      await cancelDialog(page);
    });
  }, 'shown, not saved');
});

tutorialTest('incidents', 'analyst', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/incidents'); await t.pause(2500); });
  await t.step(1, async () => {
    const incs = (await api2<{ id: string; title?: string }[]>(page, 'analyst', '/v1/incidents')) ?? [];
    const pick = incs.find((i) => !testish(i.title)) ?? incs[0];
    if (!pick) throw new Error('this stack has no incident to open');
    await go(page, `/incidents/${pick.id}`);
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible();
    await page.mouse.wheel(0, 500);
    await t.pause(3000);
  });
  await t.step(2, async () => { await page.locator('a[href^="/alerts/"]').first().click(); await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible(); await t.pause(2000); });
  await t.step(3, async () => { await go(page, '/pages'); await t.pause(3000); });
});

tutorialTest('threat-protection', 'admin', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/protection'); await t.pause(3000); });
  await t.step(1, async () => { await page.getByTestId('how-detection-works').getByText('How detection works').click(); await t.pause(4000); });
  await t.step(2, async () => {
    await go(page, '/protection/implant');
    // a finding on a real host: the ones on e2e test hosts (made by earlier test runs) are passed over
    await page.locator('li[data-finding-id]').filter({ hasNotText: /e2e/i }).locator('button[aria-expanded]').first().click();
    await t.pause(3500);
  });
  await t.step(3, async () => {
    await page.getByRole('tab', { name: /^Detectors/ }).click();
    await page.getByRole('button', { name: 'Settings' }).first().click();
    await t.pause(3500);
    await cancelDialog(page);
  }, 'shown, not changed');
});

tutorialTest('repository-scan', 'analyst', async (t) => {
  const { page } = t;
  await t.step(0, async () => {
    await go(page, '/protection/scans');
    await page.getByPlaceholder(/github.com\/owner/).fill(process.env.E2E_SCAN_REPO ?? 'https://github.com/octocat/Hello-World.git');
    await t.pause(1500);
  });
  await t.step(1, async () => { await page.getByRole('button', { name: 'Scan this address' }).click(); await expect(page.getByTestId('scan-status')).toBeVisible({ timeout: 60_000 }); await t.pause(1500); });
  await t.step(2, async () => { await expect(page.getByTestId('scan-files-scanned')).toBeVisible({ timeout: 120_000 }); await page.mouse.wheel(0, 400); await t.pause(3500); });
  await t.step(3, async () => { await t.optional('the clean-scan note', async () => { await scrollTo(page, page.locator('#scan-results')); }); await t.pause(2500); });
});

tutorialTest('ai-agent-safety', 'admin', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/protection/agents'); await t.pause(3000); });
  await t.step(1, async () => { await scrollTo(page, page.locator('#agent-collector')); await t.pause(3500); });
  await t.step(2, async () => {
    await page.getByRole('button', { name: 'Register agent' }).click();
    await page.getByLabel('Name', { exact: true }).fill('support-assistant');
    await page.getByLabel('Allowed actions').fill('read_alerts, search_knowledge');
    await t.pause(3500);
    await cancelDialog(page); // never saved: a new agent would show its decoy credentials, which are never recorded
  }, 'shown, not saved: decoy credentials are never recorded');
  await t.step(3, async () => {
    await t.optional('the disable dialog', async () => {
      await page.getByRole('button', { name: /^Disable / }).first().click();
      await page.getByLabel('Reason').fill('Shown in the tutorial: not saved');
      await t.pause(2500);
      await cancelDialog(page);
    });
  }, 'shown, not saved');
}, { manifestNote: 'The agents table also lists 3 disabled e2e test agents and the lab\'s proof agents; the API has no agent delete.' });

tutorialTest('notification-rules', 'admin', async (t) => {
  const { page } = t;
  const admin = await as(page, 'admin');
  const channels = ((await admin.get<{ items?: { id: string; name: string; enabled: boolean }[] } | { id: string; name: string; enabled: boolean }[]>('/v1/notification-channels')).data) as unknown;
  const list = (Array.isArray(channels) ? channels : (channels as { items?: { id: string; name: string; enabled: boolean }[] } | null)?.items ?? []) as { id: string; name: string; enabled: boolean }[];
  const channel = list.find((c) => c.enabled && c.name === 'SOC on-call mailbox') ?? list.find((c) => c.enabled && !testish(c.name)) ?? list.find((c) => c.enabled);
  if (!channel) { await t.optional('no enabled notification channel on this stack, so a rule could not be created', async () => { throw new Error('no channel'); }); return; }
  const name = `Tutorial rule ${Date.now().toString(36)}`;
  let ruleId: string | undefined;
  try {
    await t.step(0, async () => {
      await go(page, '/admin/notification-rules');
      await page.getByRole('button', { name: 'Create rule' }).first().click();
      await page.getByLabel('Name', { exact: true }).fill(name);
      await t.pause(2000);
      await page.getByLabel('Send to channel').selectOption(channel.id);
      await t.pause(2000);
    }, 'the rule is removed at the end');
    await t.step(1, async () => {
      await page.getByRole('dialog').getByRole('button', { name: 'Create rule' }).click();
      // the new row is the proof (the "Rule created" toast can be gone before it is looked for)
      const row = page.locator('tbody', { hasText: name });
      await expect(row).toBeVisible({ timeout: 30_000 });
      await t.pause(1500);
      await row.getByRole('button', { name: `Send test for ${name}` }).click();
      await t.pause(2500);
    });
    await t.step(2, async () => { await expect(page.getByRole('table', { name: `Deliveries of ${name}` })).toBeVisible({ timeout: 45_000 }); await t.pause(3500); });
    await t.step(3, async () => { await scrollTo(page, page.getByText('How the receiver verifies it')); await t.pause(4000); });
  } finally {
    const rules = (await admin.get<{ items?: { id: string; name: string }[] } | { id: string; name: string }[]>('/v1/notification-rules')).data as unknown;
    const arr = (Array.isArray(rules) ? rules : (rules as { items?: { id: string; name: string }[] } | null)?.items ?? []) as { id: string; name: string }[];
    ruleId = arr.find((r) => r.name === name)?.id;
    if (ruleId) { const del = await api(page, 'DELETE', `/v1/notification-rules/${ruleId}`); expect(del.status, 'the tutorial rule is removed').toBeLessThan(300); }
  }
});

tutorialTest('response-actions', 'manager', async (t) => {
  const { page } = t;
  await t.step(0, async () => {
    await go(page, '/automation');
    // a card whose text names a planted decoy credential, or a test host of an earlier e2e run (e2e-ws-...), is blurred on the recording (decoy markers are never on a recording); the caption says so
    await page.evaluate(() => {
      const hide = () => document.querySelectorAll('article').forEach((a) => { if (/decoy|e2e-ws-/i.test(a.textContent ?? '')) { (a as HTMLElement).style.filter = 'blur(14px)'; (a as HTMLElement).style.userSelect = 'none'; } });
      hide();
      new MutationObserver(hide).observe(document.body, { childList: true, subtree: true, characterData: true });
    });
    await t.pause(3500);
  }, 'cards that name a planted decoy credential or an e2e test host are blurred');
  // only actions on real hosts are scrolled to: the approved actions on e2e test hosts (made by earlier test runs) are never shown on purpose
  const real = page.locator('article').filter({ hasNotText: /e2e|decoy/i });
  await t.step(1, async () => { await t.optional('a pending action to approve', async () => { const b = real.getByRole('button', { name: /Hold to approve/ }); if (!(await b.count())) throw new Error('none on a real host'); await scrollTo(page, b); }); await t.pause(3000); }, 'shown, not approved');
  await t.step(2, async () => { await t.optional('an approved action to execute (none on a real host on this tenant)', async () => { const b = real.getByRole('button', { name: /Hold to execute/ }); if (!(await b.count())) throw new Error('none on a real host'); await scrollTo(page, b); }); await t.pause(2500); }, 'shown, not executed');
  await t.step(3, async () => {
    await page.getByRole('tab', { name: /^History/ }).click();
    await t.optional('a Release host button', async () => { await scrollTo(page, page.getByRole('button', { name: 'Release host' })); });
    await t.pause(3500);
  }, 'the isolate-and-release flow itself is proven in the release-host spec');
}, { manifestNote: 'Cards that name a planted decoy credential, or an e2e test host left by an earlier test run (the API has no delete for actions), are blurred in this recording.' });

tutorialTest('detection-rules', 'admin', async (t) => {
  const { page } = t;
  await t.step(0, async () => {
    await go(page, '/rules');
    await t.optional('the Import Sigma dialog', async () => { await page.getByRole('button', { name: 'Import Sigma' }).click(); await t.pause(3000); await cancelDialog(page); });
    await t.pause(1500);
  }, 'shown, not imported: an existing rule is used below');
  await t.step(1, async () => { await page.locator('table[aria-label="Detection rules"] tbody tr').first().getByRole('button').first().click(); await expect(page.getByRole('dialog')).toBeVisible(); await t.pause(3000); });
  await t.step(2, async () => { await t.optional('the promotion controls', async () => { await scrollTo(page, page.getByRole('button', { name: /promotion|Disable rule/ })); }); await t.pause(3000); }, 'shown, not changed');
  await t.step(3, async () => {
    await t.optional('the licence line', async () => { await scrollTo(page, page.getByTestId('rule-licence')); });
    await t.pause(3000);
    await t.optional('the Set licence dialog (only on a rule with no licence)', async () => { await page.getByRole('button', { name: 'Set licence' }).click(); await t.pause(3000); await cancelDialog(page); });
  }, 'shown, not saved: a licence cannot be changed afterwards');
});

tutorialTest('threat-hunting', 'responder', async (t) => {
  const { page } = t;
  const alerts = (await api2<{ primary_entity?: { kind: string; value: string } | null }[]>(page, 'responder', '/v1/alerts?limit=100')) ?? [];
  const host = alerts.find((a) => a.primary_entity?.kind === 'host' && !testish(a.primary_entity.value))?.primary_entity?.value ?? alerts.find((a) => a.primary_entity?.kind === 'host')?.primary_entity?.value ?? '';
  await t.step(0, async () => { await go(page, '/hunting'); await t.optional('the host field', async () => { if (host) await page.getByLabel('Host').first().fill(host); }); await t.pause(2500); });
  await t.step(1, async () => { await page.getByRole('button', { name: 'Run hunt' }).click(); await t.pause(5000); });
  await t.step(2, async () => { await t.optional('the Save hunt dialog', async () => { await page.getByRole('button', { name: 'Save hunt' }).click(); await t.pause(3000); await cancelDialog(page); }); }, 'shown, not saved');
  await t.step(3, async () => { await t.optional('the history panel', async () => { await scrollTo(page, page.getByText('History').first()); }); await t.pause(3000); });
});

tutorialTest('intel-attack', 'analyst', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/intel'); await page.getByPlaceholder(/IP, domain, URL/).fill('203.0.113.7'); await t.pause(1500); await page.getByRole('button', { name: 'Look up' }).click(); await t.pause(3500); });
  await t.step(1, async () => { await go(page, '/intel?tab=techniques'); await t.pause(3500); });
  await t.step(2, async () => { await page.locator('[aria-label="ATT&CK matrix by tactic"] button').first().click(); await expect(page.getByRole('dialog')).toBeVisible(); await t.pause(3500); });
});

tutorialTest('reports', 'manager', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/reports'); await t.pause(3500); });
  await t.step(1, async () => { await t.optional('the Generate report dialog', async () => { await page.getByRole('button', { name: 'Generate report' }).click(); await t.pause(3500); await cancelDialog(page); }); }, 'shown, not generated');
  await t.step(2, async () => { await t.optional('a finished report', async () => { await page.getByRole('tab', { name: 'Reports', exact: true }).click(); await page.getByRole('table', { name: 'Reports' }).getByRole('link').filter({ hasNotText: /e2e|load test/i }).first().click(); await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible(); await t.pause(3500); }); });
  await t.step(3, async () => { await go(page, '/reports?tab=schedules'); await t.optional('the New schedule dialog', async () => { await page.getByRole('button', { name: 'New schedule' }).click(); await t.pause(3000); await cancelDialog(page); }); }, 'shown, not saved');
});

tutorialTest('connectors', 'admin', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/integrations'); await t.pause(3500); });
  await t.step(1, async () => { await page.getByRole('button', { name: 'Add connector' }).click(); await t.pause(3000); await cancelDialog(page); }, 'shown, not saved');
  await t.step(2, async () => {
    await page.getByRole('button', { name: /^Details for/ }).first().click();
    await t.optional('the Credentials and TLS tab', async () => { await page.getByRole('tab', { name: /Credentials and TLS/ }).click(); });
    await t.pause(3500); // write-only: no credential value is ever on screen
  });
  await t.step(3, async () => { await t.optional('the job history', async () => { await page.getByRole('tab', { name: 'Job history' }).click(); }); await t.pause(3000); });
});

tutorialTest('users-roles', 'admin', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/admin/users'); await t.pause(3500); }, 'no personal e-mail is shown: the scan accounts only');
  await t.step(1, async () => { await t.optional('the role control', async () => { await scrollTo(page, page.getByRole('table', { name: 'Users' })); }); await t.pause(3000); }, 'shown, not changed');
  await t.step(2, async () => {
    await page.getByRole('button', { name: 'Invite user' }).click();
    await t.optional('the service account role', async () => { await page.getByRole('dialog').getByLabel('Role').selectOption({ label: 'Service account (sends data only)' }); });
    await t.pause(3500);
    await cancelDialog(page);
  }, 'shown, not saved');
  await t.step(3, async () => { await t.optional('the SCIM tokens tab', async () => { await page.getByRole('tab', { name: /SCIM tokens/ }).click(); }); await t.pause(3500); }, 'a token is never created on camera');
});

tutorialTest('release-readiness', 'admin', async (t) => {
  const { page } = t;
  await t.step(0, async () => { await go(page, '/admin/release-readiness'); await t.pause(3500); });
  await t.step(1, async () => { await page.mouse.wheel(0, 700); await t.pause(4000); });
  await t.step(2, async () => {
    await page.getByRole('button', { name: /^Account menu for/ }).click();
    await page.getByRole('menuitem', { name: 'About and licences' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'About and licences' })).toBeVisible();
    await t.pause(4000);
  });
});

