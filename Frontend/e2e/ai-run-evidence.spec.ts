import { expect, test, type Page } from '@playwright/test';
import { as, requireLiveStack, signIn } from './support/live';
import { ingestOwnAlert, type OwnAlert } from './support/ingest';

/**
 * What an AI investigation shows and records, against the LIVE stack (real API, real AI plane, real database): the run header names
 * the provider and model that actually ran; an analyst's disposition is stored with the run and never changes the alert's status.
 * Each test ingests its own alert through the real ingest API (support/ingest.ts) so it is repeatable without a reseed.
 */
requireLiveStack();
test.setTimeout(240_000);
test.use({ trace: 'off' });

let own: OwnAlert;
test.beforeAll(async ({ browser }) => {
  const page = await browser.newPage({ baseURL: process.env.E2E_BASE_URL, ignoreHTTPSErrors: true });
  try {
    await page.goto('/login');
    own = await ingestOwnAlert(page);
  } finally {
    await page.close();
  }
});

interface Run {
  id: string;
  status: string;
  model_policy?: string;
  error?: string | null;
  usage?: { provider: string; model?: string | null; degraded?: boolean }[];
  ai_selection?: { provider?: string; model?: string | null; requested_provider?: string | null; reason?: string | null; degraded?: boolean } | null;
}

/** As an analyst: open the alert, start an investigation, and wait until findings are shown. Returns the run id from the URL. */
async function investigate(page: Page): Promise<string> {
  await signIn(page, 'analyst');
  await page.goto(`/alerts/${own.alert.id}`);
  await page.getByRole('button', { name: /Start AI investigation|Re-run investigation/ }).click();
  await expect(page.getByRole('region', { name: 'Investigation execution graph' })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText(/Verified|Needs review/).first()).toBeVisible({ timeout: 150_000 });
  const m = /\/investigations\/([^/?#]+)/.exec(page.url());
  expect(m, `the workbench URL carries the run id: ${page.url()}`).toBeTruthy();
  return m![1]!;
}

test('run header: shows the provider and model that actually ran, and explains a deterministic choice or fallback', async ({ page }) => {
  const runId = await investigate(page);
  const run = (await (await as(page, 'analyst')).get<Run>(`/v1/investigations/${runId}`)).data!;
  const sel = run.ai_selection ?? null;
  const used = run.usage?.find((u) => u.provider !== 'deterministic' && !u.degraded) ?? run.usage?.at(-1);
  const provider = sel?.provider ?? used?.provider ?? 'deterministic';
  const model = sel?.model ?? used?.model ?? null;
  const providerName: Record<string, string> = { anthropic: 'Claude', openai: 'OpenAI', ollama: 'Ollama' };
  const expected = provider === 'deterministic' ? 'Deterministic' : model ? `${providerName[provider] ?? provider} · ${model}` : (providerName[provider] ?? provider);
  // the chip in the run header carries exactly that label
  await expect(page.getByText(expected, { exact: false }).first()).toBeVisible({ timeout: 30_000 });
  if (provider !== 'deterministic') {
    expect(expected).toMatch(/^.+ · .+$/); // a hosted run names provider AND model
  } else if (sel?.requested_provider && sel.requested_provider !== 'deterministic' && sel.reason) {
    // a hosted provider was requested but the deterministic one ran: the console says so in words, not in a code
    await expect(page.getByText(/deterministic|fell back|switched off|key/i).first()).toBeVisible();
  }
});

test('investigation disposition: records the disposition with the run, never an alert status change', async ({ page }) => {
  const runId = await investigate(page);
  const analyst = await as(page, 'analyst');
  const before = (await analyst.get<{ status: string }>(`/v1/alerts/${own.alert.id}`)).data!.status;

  const findings = page.locator('#findings');
  const disp = findings.getByRole('group', { name: 'Analyst disposition' });
  for (const n of ['Accept', 'Amend', 'Reject']) await expect(disp.getByRole('button', { name: n })).toBeVisible();
  // nothing AI-derived offers to close, suppress or de-escalate
  await expect(findings.getByRole('button', { name: /close|suppress|de-escalate/i })).toHaveCount(0);
  await disp.getByRole('button', { name: 'Reject' }).click();
  await disp.getByRole('button', { name: 'Record rejection' }).click();
  await expect(page.getByText('Disposition recorded: rejected')).toBeVisible({ timeout: 30_000 });
  await expect(disp.getByText(/Recorded:/)).toBeVisible();

  // the API holds the disposition against the RUN ...
  const mgr = await as(page, 'manager');
  const events = (await mgr.get<{ action: string; resource: string; details?: { rating?: string; categories?: string[] } }[]>(`/v1/audit-events?resource=${encodeURIComponent(`run:${runId}`)}&limit=100`)).data ?? [];
  const fb = events.filter((e) => e.action === 'investigation.feedback');
  expect(fb.length, 'a feedback event is audited against the run').toBeGreaterThan(0);
  expect(fb.at(0)!.details?.rating).toBe('incorrect');
  expect(fb.at(0)!.details?.categories).toContain('disposition:rejected');
  // ... and the ALERT is untouched: same status, and no status-change event on it
  expect((await analyst.get<{ status: string }>(`/v1/alerts/${own.alert.id}`)).data!.status).toBe(before);
  const alertEvents = (await mgr.get<{ action: string }[]>(`/v1/audit-events?resource=${encodeURIComponent(`alert:${own.alert.id}`)}&limit=100`)).data ?? [];
  expect(alertEvents.filter((e) => /alert\.(status|close|suppress|update|triage)/i.test(e.action)), 'no alert status change').toEqual([]);
});
