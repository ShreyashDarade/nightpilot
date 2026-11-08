import { describe, expect, it } from 'vitest';

/** The pure parts of scripts/make-readme-videos.mjs: which frame becomes the poster, and what the manifest says. (The script itself is run on a real recording in the release pass.) */
type Timings = { duration_s: number; steps: { at_s: number }[] };
type Mod = {
  posterTime: (t: Timings) => number;
  buildManifest: (x: { videos: { id: string; build: string | null }[]; notRecorded: { id: string; title: string; reason: string }[]; generatedAt: string; releaseDiffersByRecordings?: boolean }) => { build: string | null; videos: { id: string }[]; not_recorded: { id: string }[]; note: string; release_note?: string };
};
// @ts-ignore the script is plain JavaScript without a declaration file
const load = (): Promise<Mod> => import('../../scripts/make-readme-videos.mjs') as Promise<Mod>;

describe('the poster frame', () => {
  it('is taken inside the middle step, a few seconds in: real content, never the first frame and never the end', async () => {
    const { posterTime } = await load();
    const t = { duration_s: 40, steps: [{ at_s: 1 }, { at_s: 9 }, { at_s: 20 }, { at_s: 31 }] };
    const at = posterTime(t);
    expect(at).toBeGreaterThanOrEqual(20); // the middle step (index 2) starts at 20 s
    expect(at).toBeLessThan(31);
    expect(at).toBeGreaterThan(1);
    expect(at).toBeLessThanOrEqual(39);
  });
  it('stays inside a very short recording and handles one without steps', async () => {
    const { posterTime } = await load();
    expect(posterTime({ duration_s: 3, steps: [{ at_s: 0.2 }] })).toBeLessThanOrEqual(2);
    expect(posterTime({ duration_s: 10, steps: [] })).toBe(5);
  });
});

describe('the manifest', () => {
  it('lists recordings and the tutorials that were not recorded, each sorted by id, with the build only when every video shares one', async () => {
    const { buildManifest } = await load();
    const m = buildManifest({
      videos: [{ id: 'reports', build: 'abc123' }, { id: 'cases', build: 'abc123' }],
      notRecorded: [{ id: 'incidents', title: 'Incidents', reason: 'no incidents on this stack' }],
      generatedAt: '2026-11-08T10:00:00Z',
    });
    expect(m.videos.map((v) => v.id)).toEqual(['cases', 'reports']);
    expect(m.not_recorded.map((v) => v.id)).toEqual(['incidents']);
    expect(m.build).toBe('abc123');
    expect(m.note).toMatch(/never staged/);
    expect(buildManifest({ videos: [{ id: 'a', build: 'x' }, { id: 'b', build: 'y' }], notRecorded: [], generatedAt: '' }).build).toBeNull();
  });

  it('adds the release note only when asked and only when every video shares one build', async () => {
    const { buildManifest } = await load();
    const one = [{ id: 'a', build: 'abc123' }, { id: 'b', build: 'abc123' }];
    expect(buildManifest({ videos: one, notRecorded: [], generatedAt: '' }).release_note).toBeUndefined();
    expect(buildManifest({ videos: one, notRecorded: [], generatedAt: '', releaseDiffersByRecordings: true }).release_note).toBe('Recorded on build abc123; the release build differs from it only by these recordings (the code is identical).');
    // no single recorded build: no claim is made
    expect(buildManifest({ videos: [{ id: 'a', build: 'x' }, { id: 'b', build: 'y' }], notRecorded: [], generatedAt: '', releaseDiffersByRecordings: true }).release_note).toBeUndefined();
  });
});
