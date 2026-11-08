// Collects the licence text of every PRODUCTION package of the console into one text file that ships with the web image (served next to THIRD_PARTY_NOTICES.txt).
// MIT, ISC, BSD and OFL licences ask that the licence text and copyright notice accompany copies of the software; this is where they travel.
//
//   node scripts/collect-licences.mjs <out file>          (run in Frontend/, after `npm ci`; the web image does this at build time)
//   node scripts/collect-licences.mjs --stdout            (the dev server uses this)
//
// The production closure is the package-lock's own: every `node_modules/...` entry that is not flagged `dev` or `devOptional`. For each, the licence files in the package directory
// (LICENSE, LICENCE, COPYING, UNLICENSE, NOTICE, with any extension) are copied as written. A production package with NO such file fails the run and is named: a licence is never
// replaced by a one-word SPDX id. Stdlib only.
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const LICENCE_FILE = /^(licen[cs]e|copying|unlicen[cs]e|notice)(\.[a-z0-9]+)?$/i;
const NL = String.fromCharCode(10);
const MIT_BODY = [
  'Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction,',
  'including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is',
  'furnished to do so, subject to the following conditions:',
  '',
  'The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.',
  '',
  'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND',
  'NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,',
  'OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.',
].join(NL);

/** Packages that ship no licence file and were looked at by a person (scripts/licence-exceptions.json). Keyed by name@version. */
function readExceptions() {
  try {
    const j = JSON.parse(readFileSync(new URL('./licence-exceptions.json', import.meta.url), 'utf8'));
    return Object.fromEntries(Object.entries(j).filter(([k]) => !k.startsWith('_')));
  } catch {
    return {};
  }
}

/** The production closure of the lock: [{ name, dir }] sorted by name. */
export function productionPackages(root) {
  const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
  const out = [];
  for (const [p, info] of Object.entries(lock.packages ?? {})) {
    if (!p.startsWith('node_modules/') || info.dev || info.devOptional) continue;
    out.push({ name: p.slice(p.lastIndexOf('node_modules/') + 'node_modules/'.length), dir: join(root, p) });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name) || a.dir.localeCompare(b.dir));
}

/** { text, count, missing }: `missing` lists production packages with no installed package.json or no licence file. */
export function collectLicences(root, exceptions = readExceptions()) {
  const usedExceptions = [];
  const missing = [];
  const blocks = [];
  const pkgs = productionPackages(root);
  for (const { name, dir } of pkgs) {
    const manifest = join(dir, 'package.json');
    if (!existsSync(manifest)) { missing.push(`${name} (not installed)`); continue; }
    const meta = JSON.parse(readFileSync(manifest, 'utf8'));
    const files = readdirSync(dir).filter((f) => LICENCE_FILE.test(f)).sort();
    if (files.length === 0) {
      const ex = exceptions[`${name}@${meta.version}`];
      const holder = typeof meta.author === 'string' ? meta.author.replace(/<[^>]*>/g, '').trim() : meta.author?.name ?? '';
      if (ex && ex.licence === 'MIT' && meta.license === 'MIT' && holder) {
        const repo0 = typeof meta.repository === 'string' ? meta.repository : meta.repository?.url ?? '';
        blocks.push([`${'='.repeat(78)}`, `${name}@${meta.version}`, 'Licence: MIT', repo0 ? `Source: ${repo0}` : null,
          `NO LICENCE FILE IS SHIPPED BY THIS PACKAGE. Its package.json declares "license": "MIT" and names the author below; the standard MIT text follows with that author as the copyright holder. The package does not state a year.`,
          `${'-'.repeat(20)} MIT (standard text)${NL}Copyright (c) ${holder}${NL}${NL}${MIT_BODY}`].filter(Boolean).join(NL));
        usedExceptions.push(`${name}@${meta.version}`);
        continue;
      }
      missing.push(`${name}@${meta.version} (licence ${typeof meta.license === 'string' ? meta.license : JSON.stringify(meta.license ?? null)}, no licence file)`); continue;
    }
    const repo = typeof meta.repository === 'string' ? meta.repository : meta.repository?.url ?? '';
    const lic = typeof meta.license === 'string' ? meta.license : meta.license ? JSON.stringify(meta.license) : 'see the text below';
    const head = [`${'='.repeat(78)}`, `${name}@${meta.version}`, `Licence: ${lic}`, repo ? `Source: ${repo}` : null].filter(Boolean).join(NL);
    const bodies = files.map((f) => `${'-'.repeat(20)} ${f}${NL}${readFileSync(join(dir, f), 'utf8').replace(/\r\n/g, NL).replace(/\s+$/, '')}`);
    blocks.push(`${head}${NL}${bodies.join(NL + NL)}`);
  }
  const intro = [
    'TRIAGEPILOT AI - LICENCE TEXTS OF THE CONSOLE\'S JAVASCRIPT PACKAGES',
    '',
    `The ${blocks.length} production packages that make up the console bundle, each with the licence text and copyright notice its authors ship, copied unchanged from the installed package.`,
    'Generated at build time by Frontend/scripts/collect-licences.mjs from package-lock.json (every entry not flagged dev) and node_modules. The list of packages and their licence ids is in',
    'THIRD_PARTY_NOTICES.txt, section 3. Build-time tools (vite, typescript, vitest, playwright, ...) are not shipped and are not listed here.',
    '',
  ].join(NL);
  return { text: `${intro}${NL}${blocks.join(NL + NL)}${NL}`, count: blocks.length, total: pkgs.length, missing, usedExceptions };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const arg = process.argv[2];
  if (!arg) { console.error('usage: node scripts/collect-licences.mjs <out file> | --stdout'); process.exit(2); }
  const r = collectLicences(process.cwd());
  if (r.missing.length > 0) {
    console.error(`licence texts: ${r.missing.length} production package(s) have no licence file, so the build stops:`);
    for (const m of r.missing) console.error(`  - ${m}`);
    process.exit(1);
  }
  if (arg === '--stdout') process.stdout.write(r.text);
  else {
    writeFileSync(arg, r.text);
    for (const u of r.usedExceptions) console.log(`licence texts: ${u} ships no licence file; standard text used (scripts/licence-exceptions.json)`);
    console.log(`licence texts: ${r.count} production packages, ${Math.round(r.text.length / 1024)} KiB -> ${arg}`);
  }
}
