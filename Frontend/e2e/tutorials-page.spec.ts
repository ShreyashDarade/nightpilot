import { expect, test } from '@playwright/test';
import { goTo, requireLiveStack, signIn } from './support/live';

/**
 * The Tutorials section against the LIVE stack: reachable from the navigation and the account menu, one card per feature, a tutorial page with its steps, and an HONEST recording area: a real
 * player when the recording file is served as a video, "not recorded yet" when it is not. Never a placeholder player. (Recording the videos is a separate opt-in, e2e/tutorials.)
 */
requireLiveStack();
test.use({ trace: 'off' });

const FEATURES = 16;

test('tutorials: listed from the navigation and the account menu, each opens with its steps, and the recording is a real video or honestly absent', async ({ page }) => {
  await signIn(page, 'analyst');

  // the navigation has a Tutorials entry and the account menu offers it too
  await page.getByRole('link', { name: 'Tutorials' }).first().click();
  await expect(page.getByRole('heading', { level: 1, name: 'Tutorials' })).toBeVisible();
  const cards = page.locator('li[data-tutorial-id]');
  await expect(cards).toHaveCount(FEATURES);
  await page.getByRole('button', { name: /^Account menu for/ }).click();
  await expect(page.getByRole('menuitem', { name: 'Tutorials' })).toBeVisible();
  await page.keyboard.press('Escape');

  // one tutorial page: the steps, and the recording area follows what the server really has
  await cards.first().getByRole('link').first().click();
  const steps = page.getByRole('list', { name: 'Tutorial steps' }).locator('li');
  await expect(steps.first()).toBeVisible({ timeout: 30_000 }); // count() does not wait: the tutorial page must have rendered its steps first
  expect(await steps.count()).toBeGreaterThanOrEqual(3);
  await expect(steps.first()).toContainText('You should see');
  const id = new URL(page.url()).pathname.split('/').pop()!;
  const head = await page.evaluate(async (i) => { const r = await fetch(`/tutorial-media/${i}.webm`, { method: 'HEAD', cache: 'no-cache' }); return { ok: r.ok, type: r.headers.get('content-type') ?? '' }; }, id);
  // E2E_EXPECT_VIDEOS=1 (the smoke run on an image that ships the recordings): every one of the 16 recordings must be served as a video; an absent one is a failure, not an "unverified" note
  if (process.env.E2E_EXPECT_VIDEOS === '1') {
    const ids = await cards.evaluateAll((els) => els.map((e) => e.getAttribute('data-tutorial-id') ?? ''));
    const served = await page.evaluate(async (list) => Promise.all(list.map(async (i) => { const r = await fetch(`/tutorial-media/${i}.webm`, { method: 'HEAD', cache: 'no-cache' }); return { id: i, ok: r.ok, type: r.headers.get('content-type') ?? '' }; })), ids);
    expect(served.filter((x) => !(x.ok && /^video\//.test(x.type))).map((x) => x.id), 'recordings not served as video').toEqual([]);
  }
  if (/^video\//.test(head.type) && head.ok) {
    await expect(page.getByTestId('tutorial-video')).toBeVisible();
    await expect(page.getByTestId('tutorial-not-recorded')).toHaveCount(0);
    const playable = await page.getByTestId('tutorial-video').evaluate((v: HTMLVideoElement) => new Promise<boolean>((resolve) => { if (v.readyState >= 1) resolve(true); v.addEventListener('loadedmetadata', () => resolve(true)); v.addEventListener('error', () => resolve(false)); setTimeout(() => resolve(false), 15_000); }));
    expect(playable, 'the recording loads in the browser').toBe(true);
  } else {
    await expect(page.getByTestId('tutorial-not-recorded')).toBeVisible();
    await expect(page.getByTestId('tutorial-video')).toHaveCount(0);
    test.info().annotations.push({ type: 'unverified', description: `the recording of ${id} is not on this stack yet (the file answered ${head.type || 'nothing'}); the player was not exercised` });
  }

  // the developer tutorials: five cards, each opens its text with runnable code blocks, and a missing file is an error, not an empty page
  await goTo(page, '/tutorials', /Tutorials/);
  await expect(page.locator('li[data-developer-doc]')).toHaveCount(5);
  await page.locator('li[data-developer-doc]').first().getByRole('link').click();
  await expect(page.getByRole('heading', { name: /Sign in and call the API/ }).first()).toBeVisible();
  await expect(page.getByTestId('doc-unavailable')).toHaveCount(0);
  await expect(page.getByTestId('doc-code').first()).toBeVisible({ timeout: 30_000 }); // the text is fetched after the heading shows: wait for the first block before counting
  expect(await page.getByTestId('doc-code').count(), 'the examples are shown as code blocks').toBeGreaterThan(3);
  await expect(page.getByRole('link', { name: 'Send events, and sign them' })).toBeVisible(); // the "Next" link
  const doc = await page.evaluate(async () => { const r = await fetch('/tutorial-docs/scripts/webhook_verifier.py', { cache: 'no-cache' }); return { status: r.status, type: r.headers.get('content-type') ?? '' }; });
  expect(doc.status).toBe(200);
  expect(doc.type).not.toMatch(/html/);

  // a tutorial that does not exist says so
  await goTo(page, '/tutorials/no-such-tutorial', /Tutorials/);
  await expect(page.getByText('No such tutorial')).toBeVisible();
});
