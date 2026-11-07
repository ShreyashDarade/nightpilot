// Fails when a production bundle carries mock or demo artefacts.
// Usage: node scripts/check-prod-bundle.mjs [distDir]   (default: dist)
// Run by the production web image build (deploy/prod/web/Dockerfile) right after `npm run build`, by `npm run check:prod-bundle`,
// and exercised with good and bad fixtures by src/lib/config/prod-bundle.test.ts.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Files that must not exist anywhere in the output (matched on the path relative to the dist root). */
const FORBIDDEN_FILES = [/(^|[\/])mockServiceWorker\.js$/, /mock-idp/i, /demo-accounts/i, /(^|[\/._-])msw([\/._-]|$)/i];

/** Text that must not occur in any text file of the output: MSW, the mock identity provider, demo logins and their password. */
const FORBIDDEN_TEXT = [
  ['MSW mocks active', 'MSW start-up banner'],
  ['setupWorker', 'MSW worker setup'],
  ['mockServiceWorker', 'MSW service worker registration'],
  ['tp_mock_degraded', 'mock-only demo switch'],
  ['demo1234', 'demo password'],
  ['Demo accounts', 'demo accounts panel'],
  ['l1@acme.test', 'demo login'],
  ['l2@acme.test', 'demo login'],
  ['manager@acme.test', 'demo login'],
  ['admin@northstar.test', 'demo login'],
  ['analyst@globex.test', 'demo login'],
  ['customer@acme.test', 'demo login'],
];

/** Modules that must not appear in a production source map's `sources`. */
const FORBIDDEN_SOURCES = [/[\/]src[\/]mocks[\/]/, /mock-idp/i, /demo-accounts/i, /[\/]node_modules[\/]msw[\/]/, /[\/]node_modules[\/]@mswjs[\/]/];

const TEXT_EXT = /\.(js|mjs|css|html|map|json|txt|svg|webmanifest)$/i;

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else yield p;
  }
}

export function checkProdBundle(dist) {
  const problems = [];
  let files = 0;
  if (!existsSync(dist)) return { files, problems: [`${dist}: directory does not exist (run the build first)`] };
  for (const file of walk(dist)) {
    files += 1;
    const rel = relative(dist, file);
    for (const re of FORBIDDEN_FILES) if (re.test(rel)) problems.push(`${rel}: file must not ship in a production bundle (${re})`);
    if (!TEXT_EXT.test(file)) continue;
    const text = readFileSync(file, 'utf8');
    if (/\.map$/i.test(file)) {
      // A source map embeds the unminified source of every module in the bundle, including code that the build removed from the
      // JavaScript, so its text is not evidence. What matters is which modules were bundled: `sources` must name no mock file.
      let sources = [];
      try {
        sources = JSON.parse(text).sources ?? [];
      } catch {
        problems.push(`${rel}: source map is not valid JSON`);
      }
      for (const s of sources) for (const re of FORBIDDEN_SOURCES) if (re.test(s)) problems.push(`${rel}: bundles ${s} (${re})`);
      continue;
    }
    for (const [needle, why] of FORBIDDEN_TEXT) if (text.includes(needle)) problems.push(`${rel}: contains "${needle}" (${why})`);
  }
  if (files === 0) problems.push(`${dist}: no files found (is this the build output?)`);
  return { files, problems };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dist = process.argv[2] ?? 'dist';
  const { files, problems } = checkProdBundle(dist);
  if (problems.length) {
    console.error(`check-prod-bundle: ${problems.length} problem(s) in ${dist} (${files} files scanned)`);
    for (const p of problems) console.error(`  ${p}`);
    process.exit(1);
  }
  console.log(`check-prod-bundle: ${dist} is clean (${files} files scanned, no mock or demo artefacts)`);
}
