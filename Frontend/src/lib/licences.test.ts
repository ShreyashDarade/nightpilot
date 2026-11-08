import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * scripts/collect-licences.mjs writes the licence text of every production package into the web image. These tests run the real script: once on the real node_modules of this checkout (every
 * production package of the lock must yield a licence text, and nothing that is dev-only may be listed), and on tiny temporary projects for the two decisions it makes: a package with no licence
 * file stops the build and is named, and a dev-only package is ignored.
 */
const SCRIPT = path.resolve(process.cwd(), 'scripts/collect-licences.mjs');
const run = (cwd: string, ...args: string[]) => spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8' });
const made: string[] = [];
afterAll(() => made.forEach((d) => rmSync(d, { recursive: true, force: true })));

function project(packages: Record<string, { files?: Record<string, string>; license?: string; dev?: boolean; version?: string }>): string {
  const root = mkdtempSync(path.join(tmpdir(), 'tp-lic-'));
  made.push(root);
  const lock: Record<string, unknown> = { '': {} };
  for (const [name, p] of Object.entries(packages)) {
    lock[`node_modules/${name}`] = { version: p.version ?? '1.0.0', ...(p.dev ? { dev: true } : {}) };
    const dir = path.join(root, 'node_modules', name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version: p.version ?? '1.0.0', license: p.license ?? 'MIT' }));
    for (const [f, text] of Object.entries(p.files ?? {})) writeFileSync(path.join(dir, f), text);
  }
  writeFileSync(path.join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: lock }));
  return root;
}

describe('licence texts for the web image', () => {
  it('on the real node_modules: every production package of the lock gets a licence text, and the output says so', () => {
    const out = path.join(mkdtempSync(path.join(tmpdir(), 'tp-lic-out-')), 'licences.txt');
    made.push(path.dirname(out));
    const r = run(process.cwd(), out);
    expect(r.status, r.stderr).toBe(0);
    const lock = JSON.parse(readFileSync(path.resolve(process.cwd(), 'package-lock.json'), 'utf8')) as { packages: Record<string, { dev?: boolean; devOptional?: boolean }> };
    const prod = Object.entries(lock.packages).filter(([p, i]) => p.startsWith('node_modules/') && !i.dev && !i.devOptional).map(([p]) => p.slice(p.lastIndexOf('node_modules/') + 13));
    const text = readFileSync(out, 'utf8');
    expect(prod.length).toBeGreaterThan(50);
    for (const name of prod) expect(text, name).toContain(`${name}@`);
    // a build tool that is not shipped must not be listed
    expect(text).not.toMatch(/^vitest@/m);
    expect(text).not.toMatch(/^typescript@/m);
    // the fonts' OFL text travels with them
    expect(text).toMatch(/@fontsource-variable\/inter@[\s\S]*?SIL OPEN FONT LICENSE/i);
  });

  it('a production package with no licence file stops the run, is named, and writes nothing', () => {
    const root = project({ good: { files: { LICENSE: 'MIT License\nCopyright (c) Someone' } }, bare: { license: 'MIT' } });
    const out = path.join(root, 'out.txt');
    const r = run(root, out);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('bare@1.0.0');
    expect(r.stderr).not.toContain('good@');
    expect(existsSync(out)).toBe(false);
  });

  it('copies LICENSE and NOTICE files as written, and ignores a package that is only used to build', () => {
    const root = project({
      lib: { files: { LICENSE: 'Apache License\nVersion 2.0', NOTICE: 'Lib\nCopyright 2020 Someone' }, license: 'Apache-2.0' },
      buildtool: { dev: true },
    });
    const out = path.join(root, 'out.txt');
    const r = run(root, out);
    expect(r.status, r.stderr).toBe(0);
    const text = readFileSync(out, 'utf8');
    expect(text).toContain('lib@1.0.0');
    expect(text).toContain('Licence: Apache-2.0');
    expect(text).toContain('Apache License\nVersion 2.0');
    expect(text).toContain('Lib\nCopyright 2020 Someone');
    expect(text).not.toContain('buildtool');
  });

  it('the one exception on file is keyed by name and version, so a new version fails again', () => {
    const ex = JSON.parse(readFileSync(path.resolve(process.cwd(), 'scripts/licence-exceptions.json'), 'utf8')) as Record<string, { licence: string }>;
    const keys = Object.keys(ex).filter((k) => !k.startsWith('_'));
    expect(keys).toEqual(['react-remove-scroll-bar@2.3.8']);
    const root = project({ 'react-remove-scroll-bar': { version: '9.9.9', license: 'MIT' } });
    const r = run(root, path.join(root, 'out.txt'));
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('react-remove-scroll-bar@9.9.9');
  });
});
