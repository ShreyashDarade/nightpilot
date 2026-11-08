// Builds the README copy of the tutorial recordings: assets/videos/<id>.webm, a poster frame assets/videos/<id>.png taken from the SAME recording, and the manifest assets/videos/videos.json.
//
//   node scripts/make-readme-videos.mjs [--media public/tutorial-media] [--out ../assets/videos] [--max-mb 3]
//
// Run it after the recorder (e2e/tutorials, E2E_TUTORIALS=1) and scripts/compress-tutorials.mjs. A recording over the size limit is NOT copied: it is listed in the manifest as not recorded, with the
// reason. A tutorial the recorder skipped for lack of real data (assets/videos/.skipped) is listed the same way. Nothing is staged. The poster is a real frame from the middle of the flow, never a
// title card; review every poster for secrets before it is committed. Playwright's ffmpeg has no H.264 encoder, so the videos stay WebM (GitHub's file viewer plays them).
// Stdlib only.
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { playwrightFfmpeg } from './compress-tutorials.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));

/** The moment of the recording to use as the poster: inside the middle step, a few seconds in, so real content is on screen (never the first frame, never the end). */
export function posterTime(t) {
  const steps = t.steps ?? [];
  const dur = Number(t.duration_s) || 0;
  if (steps.length === 0) return Math.max(1, dur / 2);
  const i = Math.floor(steps.length / 2);
  const start = steps[i].at_s;
  const end = steps[i + 1]?.at_s ?? dur;
  const at = start + Math.min(3, Math.max(1, (end - start) / 2));
  return Math.max(1, Math.min(at, Math.max(1, dur - 1)));
}

/** The manifest from the recordings that were copied and the tutorials that were not recorded. */
export function buildManifest({ videos, notRecorded, generatedAt, releaseDiffersByRecordings = false }) {
  const builds = [...new Set(videos.map((v) => v.build).filter(Boolean))];
  // --release-differs-by-recordings: the recordings were made on a build whose code is the release's; the release commit adds only these files (media-only commit), so its hash cannot be the recorded one
  const recordedOn = builds.length === 1 ? builds[0] : null;
  return {
    generated_at: generatedAt,
    note: 'Every video is a Playwright recording of the console on a real stack with the scan accounts, on the data of the lab scan tenants (each entry names its tenant). The sign-in is never recorded; no secret or decoy marker is on screen. A tutorial with no real data on the stack is listed under not_recorded, never staged.',
    build: recordedOn,
    ...(releaseDiffersByRecordings && recordedOn ? { release_note: `Recorded on build ${recordedOn}; the release build differs from it only by these recordings (the code is identical).` } : {}),
    videos: [...videos].sort((a, b) => a.id.localeCompare(b.id)),
    not_recorded: [...notRecorded].sort((a, b) => a.id.localeCompare(b.id)),
  };
}

function expectedIds() {
  try {
    const src = readFileSync(join(HERE, '../src/lib/domain/tutorials.ts'), 'utf8');
    return [...src.matchAll(/^\s+id: '([a-z0-9-]+)', title:/gm)].map((m) => m[1]);
  } catch {
    return [];
  }
}

function main() {
  const args = process.argv.slice(2);
  const opt = (name, dflt) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : dflt; };
  const media = resolve(opt('--media', join(HERE, '../public/tutorial-media')));
  const out = resolve(opt('--out', join(HERE, '../../assets/videos')));
  const maxBytes = Number(opt('--max-mb', '3')) * 1024 * 1024;
  const ffmpeg = playwrightFfmpeg();
  if (!ffmpeg) { console.error('Playwright\'s ffmpeg was not found (npx playwright install ffmpeg)'); process.exit(2); }
  mkdirSync(out, { recursive: true });

  const videos = [];
  const notRecorded = [];
  for (const f of readdirSync(media).filter((x) => x.endsWith('.json')).sort()) {
    const t = JSON.parse(readFileSync(join(media, f), 'utf8'));
    const webm = join(media, `${t.id}.webm`);
    if (!t.id || !existsSync(webm)) continue;
    const size = statSync(webm).size;
    if (size > maxBytes) { notRecorded.push({ id: t.id, title: t.title ?? t.id, reason: `the recording is ${(size / 1048576).toFixed(2)} MB, over the ${(maxBytes / 1048576).toFixed(0)} MB limit even after compression` }); continue; }
    copyFileSync(webm, join(out, `${t.id}.webm`));
    const poster = join(out, `${t.id}.png`);
    const at = posterTime(t);
    execFileSync(ffmpeg, ['-y', '-loglevel', 'error', '-ss', at.toFixed(2), '-i', webm, '-frames:v', '1', poster], { stdio: ['ignore', 'ignore', 'inherit'] });
    if (!existsSync(poster) || statSync(poster).size === 0) { notRecorded.push({ id: t.id, title: t.title ?? t.id, reason: 'no poster frame could be taken from the recording' }); rmSync(join(out, `${t.id}.webm`), { force: true }); continue; }
    videos.push({
      id: t.id, title: t.title ?? t.id, feature: t.feature ?? '', console_url: t.route ?? '', role: t.role ?? null,
      tenant: t.tenant ?? null, ...(t.fell_back ? { fell_back: t.fell_back } : {}), ...(t.note ? { note: t.note } : {}), ...(Array.isArray(t.unverified) && t.unverified.length ? { unverified_steps: t.unverified } : {}),
      file: `assets/videos/${t.id}.webm`, poster: `assets/videos/${t.id}.png`, poster_at_s: Number(at.toFixed(2)),
      duration_s: t.duration_s, size_bytes: size, recorded_at: t.recorded_at ?? null, build: t.build ?? null,
    });
  }
  // tutorials the recorder skipped for lack of real data (unless this run did record them)
  const skipDir = join(out, '.skipped');
  if (existsSync(skipDir)) {
    for (const f of readdirSync(skipDir).filter((x) => x.endsWith('.json'))) {
      const s = JSON.parse(readFileSync(join(skipDir, f), 'utf8'));
      if (!videos.some((v) => v.id === s.id) && !notRecorded.some((n) => n.id === s.id)) notRecorded.push({ id: s.id, title: s.title ?? s.id, reason: s.reason });
    }
    rmSync(skipDir, { recursive: true, force: true });
  }
  // a tutorial in the catalogue with neither a recording nor a note: say so rather than leave it out
  for (const id of expectedIds()) {
    if (!videos.some((v) => v.id === id) && !notRecorded.some((n) => n.id === id)) notRecorded.push({ id, title: id, reason: 'not recorded in this run (no recording and no skip note)' });
  }
  const manifest = buildManifest({ videos, notRecorded, generatedAt: new Date().toISOString(), releaseDiffersByRecordings: args.includes('--release-differs-by-recordings') });
  writeFileSync(join(out, 'videos.json'), JSON.stringify(manifest, null, 2) + String.fromCharCode(10));
  console.log(`README videos: ${videos.length} recorded, ${notRecorded.length} not recorded -> ${join(out, 'videos.json')}`);
  for (const n of notRecorded) console.log(`  not recorded: ${n.id}: ${n.reason}`);
  process.exit(0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
