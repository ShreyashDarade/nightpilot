import { expect, test, type BrowserContext, type Page } from '@playwright/test';
import { mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { TUTORIALS, buildVtt, type TutorialTimings } from '../../../src/lib/domain/tutorials';
import { BASE_URL, as, signIn, type RoleKey } from '../../support/live';
import { FORBIDDEN_SCREENS, NEED, TENANT_ID, tenantFor } from '../needs';

/**
 * The tutorial recorder. OPT IN (E2E_TUTORIALS=1) because it records on a live stack. Each tutorial of src/lib/domain/tutorials.ts is performed on REAL data with the scan accounts, in a fresh
 * browser context with video on (1280x720, slowMo), and a caption over the page naming the step being shown. It writes, into Frontend/public/tutorial-media/:
 *   <id>.webm  the recording        <id>.json  when each step started (seconds from the start of the video)        <id>.vtt  the same steps as captions
 * Rules it keeps: the sign-in happens in a separate context that is NOT recorded (no password is ever on a video); a flow never opens the decoy-marker dialog or any secret; a step that would create
 * something permanent is shown up to its Save button and cancelled (said on screen); each recording should stay under 60 s and 3 MB (noted as an annotation when it does not).
 */
export const MEDIA_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../public/tutorial-media');
/** Where "not recorded" notes go (assets/videos/.skipped at the repository root); scripts/make-readme-videos.mjs turns them into the manifest's not_recorded list. */
export const SKIP_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../assets/videos/.skipped');
export const MAX_SECONDS = 60;
export const MAX_BYTES = 3 * 1024 * 1024;
export const SLOW_MO = 200;

export interface Rec {
  page: Page;
  /** The caption and the timing for step `n` of the written tutorial (0-based), then the flow for it. `note` is added to the caption (for example "shown, not saved"). */
  step(n: number, flow: () => Promise<void>, note?: string): Promise<void>;
  /** Lets the viewer read what is on screen. */
  pause(ms?: number): Promise<void>;
  /** Something that depends on what the stack holds: done when possible, recorded as unverified when not, never faked. */
  optional(what: string, flow: () => Promise<void>): Promise<boolean>;
}

const OVERLAY = `(() => {
  const ensure = () => {
    let el = document.getElementById('tp-tutorial-caption');
    if (!el) {
      el = document.createElement('div');
      el.id = 'tp-tutorial-caption';
      el.setAttribute('role', 'status');
      const s = el.style;
      s.position = 'fixed'; s.left = '50%'; s.bottom = '24px'; s.transform = 'translateX(-50%)'; s.maxWidth = '84%'; s.padding = '12px 22px';
      s.background = 'rgba(8,12,24,0.94)'; s.color = '#ffffff'; s.font = '600 20px system-ui, sans-serif'; s.borderRadius = '10px';
      s.border = '1px solid rgba(34,211,238,0.7)'; s.zIndex = '2147483647'; s.pointerEvents = 'none'; s.textAlign = 'center'; s.display = 'none';
      (document.body || document.documentElement).appendChild(el);
    }
    return el;
  };
  window.__tpCaption = (text) => {
    try { sessionStorage.setItem('tp_caption', text || ''); } catch (e) {}
    const el = ensure(); el.textContent = text || ''; el.style.display = text ? 'block' : 'none';
  };
  document.addEventListener('DOMContentLoaded', () => { try { const t = sessionStorage.getItem('tp_caption'); if (t) window.__tpCaption(t); } catch (e) {} });
})();`;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export interface TutorialOptions {
  /**
   * The REAL data this flow shows, checked before anything is recorded (as the signed-in role, in the context that is not recorded). Return null when the stack has it, or the reason when it
   * does not: the tutorial is then NOT recorded and the reason is listed (assets/videos/.skipped, then videos.json "not_recorded"). A recording is never staged to make up for missing data.
   * Default: the check for this id in e2e/tutorials/needs.ts.
   */
  needs?: (page: Page) => Promise<string | null>;
  /** A sentence for the README manifest entry of this video (what the screen also shows that a viewer should know). */
  manifestNote?: string;
}

/** Registers one recorded tutorial as a test. `role` is the scan-account role the flow signs in as. */
export function tutorialTest(id: string, role: RoleKey, flow: (t: Rec) => Promise<void>, options: TutorialOptions = {}): void {
  const tut = TUTORIALS.find((x) => x.id === id);
  if (!tut) throw new Error(`no tutorial "${id}" in src/lib/domain/tutorials.ts`);
  test.describe(`tutorial ${id}`, () => {
    // the slow-motion launch option and trace: off are set once at the top of tutorials.spec.ts (test.use cannot be called inside a describe group)
    const tenantBefore = process.env.E2E_TENANT;
    test.afterEach(() => { if (tenantBefore === undefined) delete process.env.E2E_TENANT; else process.env.E2E_TENANT = tenantBefore; });
    test(`records: ${tut.title}`, async ({ browser }) => {
      test.skip(process.env.E2E_TUTORIALS !== '1', 'opt-in: set E2E_TUTORIALS=1 to record the tutorials on a live stack');
      test.skip(!BASE_URL, 'set E2E_BASE_URL to the live stack');
      test.setTimeout(240_000);
      mkdirSync(MEDIA_DIR, { recursive: true });
      const unverifiedNotes: string[] = [];
      const unverified = (description: string) => { unverifiedNotes.push(description); test.info().annotations.push({ type: 'unverified', description }); };

      // 1) sign in in a context that is NOT recorded, keep only its session. The tenant is chosen per tutorial (needs.ts TENANT); when the flow's own data check fails there, the fallback tenant is tried, and the
      //    tenant the recording was made on goes into its manifest entry. E2E_TUTORIAL_TENANT=<key> forces one tenant for every tutorial (no fallback).
      const plan = process.env.E2E_TUTORIAL_TENANT ? { tenant: process.env.E2E_TUTORIAL_TENANT, fallback: undefined } : tenantFor(id);
      const candidates = [plan.tenant, ...(plan.fallback && plan.fallback !== plan.tenant ? [plan.fallback] : [])];
      const firstLine = (e: unknown) => (e instanceof Error ? e.message.split(String.fromCharCode(10))[0] : String(e));
      let tenant = candidates[0];
      let state: Awaited<ReturnType<BrowserContext['storageState']>> | undefined;
      let missing: string | null = null;
      let build: string | null = process.env.E2E_BUILD_TAG ?? null;
      const tried: string[] = [];
      for (const [i, cand] of candidates.entries()) {
        process.env.E2E_TENANT = cand;
        tenant = cand;
        const plain = await browser.newContext({ baseURL: BASE_URL, ignoreHTTPSErrors: true, viewport: { width: 1280, height: 720 } });
        const login = await plain.newPage();
        await signIn(login, role, cand);
        state = await plain.storageState();
        // the real data this tutorial shows must exist on the tenant: otherwise try the fallback, and at last record nothing and say why
        missing = null;
        try { missing = (await (options.needs ?? NEED[id])?.(login)) ?? null; } catch (e) { missing = `the data check failed: ${firstLine(e)}`; }
        if (!missing && !build) {
          // the build the recording was made on (read from the platform status, which only an administrator may read)
          try {
            const st = await (await as(login, 'admin')).get<{ build?: { commit?: string | null } }>('/v1/admin/platform-status');
            build = st.data?.build?.commit ? st.data.build.commit.slice(0, 12) : null;
          } catch { build = null; }
        }
        await plain.close();
        if (!missing) break;
        tried.push(`tenant ${TENANT_ID[cand] ?? cand}: ${missing}`);
        if (i === candidates.length - 1) break;
      }
      const fellBack = tenant !== candidates[0] ? `the data check failed on ${TENANT_ID[candidates[0]] ?? candidates[0]}: ${tried[0]?.replace(/^tenant [^:]+: /, '')}` : null;
      if (missing) {
        mkdirSync(SKIP_DIR, { recursive: true });
        const reason = tried.join('; ');
        writeFileSync(path.join(SKIP_DIR, `${id}.json`), JSON.stringify({ id, title: tut.title, reason }, null, 2));
        unverified(`not recorded: ${reason}`);
        test.skip(true, `no real data for this tutorial: ${reason}`);
      }

      // 2) record the flow in a fresh context with that session
      const ctx: BrowserContext = await browser.newContext({
        baseURL: BASE_URL, ignoreHTTPSErrors: true, viewport: { width: 1280, height: 720 }, storageState: state!,
        recordVideo: { dir: path.join(MEDIA_DIR, '.tmp'), size: { width: 1280, height: 720 } },
      });
      await ctx.addInitScript(OVERLAY);
      const t0 = Date.now();
      const page = await ctx.newPage();
      const marks: { at_s: number; text: string }[] = [];
      // a screen that must never be on a recording of this tenant (see FORBIDDEN_SCREENS): the tutorial fails and nothing is saved
      let forbidden: string | null = null;
      page.on('framenavigated', (f) => {
        if (f !== page.mainFrame()) return;
        try {
          const p = new URL(f.url()).pathname;
          if (FORBIDDEN_SCREENS[tenant]?.test(p)) forbidden = p;
        } catch { /* about:blank */ }
      });
      const noForbidden = () => { if (forbidden) throw new Error(`the flow reached ${forbidden}, a screen that must not be recorded on tenant ${TENANT_ID[tenant] ?? tenant} (it shows records that are not real data): nothing was saved`); };
      const caption = (text: string) => page.evaluate((x) => (window as unknown as { __tpCaption?: (t: string) => void }).__tpCaption?.(x), text).catch(() => undefined);
      const rec: Rec = {
        page,
        pause: async (ms = 1500) => { await sleep(ms); },
        async step(n, run, note) {
          const s = tut.steps[n];
          if (!s) throw new Error(`tutorial ${id} has no step ${n + 1}`);
          marks.push({ at_s: Number(((Date.now() - t0) / 1000).toFixed(2)), text: s.do + (note ? ` (${note})` : '') });
          await caption(`Step ${n + 1}. ${s.do}${note ? ` (${note})` : ''}`);
          await run();
          noForbidden();
          await sleep(1200);
        },
        async optional(what, run) {
          try { await run(); return true; } catch (e) { unverified(`${what}: ${e instanceof Error ? e.message.split(String.fromCharCode(10))[0] : String(e)}`); return false; }
        },
      };
      let failure: unknown;
      try {
        await page.goto('/');
        await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 60_000 });
        await sleep(800);
        await flow(rec);
        noForbidden();
      } catch (e) {
        failure = e;
      }
      await caption('');
      const duration_s = Number(((Date.now() - t0) / 1000).toFixed(2));
      const video = page.video();
      await ctx.close();
      if (failure) throw failure;
      if (!video) throw new Error('no video was recorded');

      // 3) write the recording, its step timings and its captions
      const webm = path.join(MEDIA_DIR, `${id}.webm`);
      await video.saveAs(webm);
      rmSync(path.join(MEDIA_DIR, '.tmp'), { recursive: true, force: true });
      rmSync(path.join(SKIP_DIR, `${id}.json`), { force: true }); // recorded now: an older "not recorded" note is stale
      const timings: TutorialTimings = { id, duration_s, steps: marks };
      // the extra fields feed the README manifest (scripts/make-readme-videos.mjs); the console's reader ignores them
      writeFileSync(path.join(MEDIA_DIR, `${id}.json`), JSON.stringify({ ...timings, title: tut.title, feature: tut.summary, route: tut.route, role, tenant: TENANT_ID[tenant] ?? tenant, fell_back: fellBack, note: options.manifestNote ?? null, unverified: unverifiedNotes, recorded_at: new Date().toISOString(), build }, null, 2));
      writeFileSync(path.join(MEDIA_DIR, `${id}.vtt`), buildVtt(timings));
      const bytes = statSync(webm).size;
      test.info().annotations.push({ type: 'recorded', description: `${id}: ${duration_s}s, ${(bytes / 1024 / 1024).toFixed(2)} MB` });
      if (duration_s > MAX_SECONDS) unverified(`${id} is ${duration_s}s long (aim: under ${MAX_SECONDS}s): shorten the flow`);
      if (bytes > MAX_BYTES) unverified(`${id} is ${(bytes / 1024 / 1024).toFixed(2)} MB (aim: under 3 MB): run scripts/compress-tutorials.mjs`);
    });
  });
}

