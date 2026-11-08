// Re-encodes tutorial recordings that are over the size limit (default 3 MB) with the ffmpeg build that ships with Playwright (VP9 in WebM, no audio: the only video encoder that build has), keeping 1280x720.
//
//   node scripts/compress-tutorials.mjs [folder] [--max-mb 3]       (default folder: public/tutorial-media)
//
// A file is replaced only when the new one is smaller; one that is still over the limit is reported, never hidden. Stdlib only.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, renameSync, statSync, unlinkSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/** The ffmpeg binary Playwright installed (it records with it), or null. */
export function playwrightFfmpeg() {
  const bases = [process.env.PLAYWRIGHT_BROWSERS_PATH, process.env.LOCALAPPDATA && join(process.env.LOCALAPPDATA, 'ms-playwright'), join(homedir(), '.cache', 'ms-playwright'), join(homedir(), 'Library', 'Caches', 'ms-playwright')].filter(Boolean);
  const exe = process.platform === 'win32' ? 'ffmpeg-win64.exe' : process.platform === 'darwin' ? 'ffmpeg-mac' : 'ffmpeg-linux';
  for (const b of bases) {
    if (!existsSync(b)) continue;
    for (const d of readdirSync(b).filter((x) => x.startsWith('ffmpeg-')).sort().reverse()) {
      const p = join(b, d, exe);
      if (existsSync(p)) return p;
    }
  }
  return null;
}

function main() {
  const args = process.argv.slice(2);
  const maxIdx = args.indexOf('--max-mb');
  const maxMb = maxIdx >= 0 ? Number(args[maxIdx + 1]) : 3;
  const folder = resolve(args.find((a, i) => !a.startsWith('--') && i !== maxIdx + 1) ?? 'public/tutorial-media');
  if (!existsSync(folder)) { console.error(`no folder ${folder}`); process.exit(2); }
  const ffmpeg = playwrightFfmpeg();
  if (!ffmpeg) { console.error('Playwright\'s ffmpeg was not found (run: npx playwright install ffmpeg)'); process.exit(2); }
  const limit = maxMb * 1024 * 1024;
  let over = 0;
  for (const f of readdirSync(folder).filter((x) => x.endsWith('.webm')).sort()) {
    const file = join(folder, f);
    const before = statSync(file).size;
    if (before <= limit) { console.log(`${f}: ${(before / 1048576).toFixed(2)} MB, fine`); continue; }
    const tmp = join(folder, `${f}.compressing.webm`);
    // lower and lower bitrate until it fits
    let size = before;
    for (const kbps of [500, 350, 250, 160]) {
      try {
        execFileSync(ffmpeg, ['-y', '-loglevel', 'error', '-i', file, '-an', '-c:v', 'libvpx-vp9', '-b:v', `${kbps}k`, '-crf', '36', '-deadline', 'good', '-cpu-used', '4', '-vf', 'scale=1280:720', '-f', 'webm', tmp], { stdio: ['ignore', 'ignore', 'inherit'] });
      } catch (e) { console.error(`${f}: ffmpeg failed at ${kbps} kbps: ${e instanceof Error ? e.message : e}`); break; }
      size = statSync(tmp).size;
      if (size <= limit) break;
    }
    if (existsSync(tmp) && size < before) { unlinkSync(file); renameSync(tmp, file); } else if (existsSync(tmp)) unlinkSync(tmp);
    const now = statSync(file).size;
    console.log(`${f}: ${(before / 1048576).toFixed(2)} MB -> ${(now / 1048576).toFixed(2)} MB${now > limit ? '  STILL OVER THE LIMIT' : ''}`);
    if (now > limit) over += 1;
  }
  process.exit(over ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
