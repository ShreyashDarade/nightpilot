import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

/** The production-bundle checker (scripts/check-prod-bundle.mjs) passes a clean bundle and rejects each kind of mock or demo artefact. */
const SCRIPT = path.resolve(__dirname, '../../scripts/check-prod-bundle.mjs');
const dirs: string[] = [];

function dist(files: Record<string, string>) {
  const d = mkdtempSync(path.join(tmpdir(), 'tp-dist-'));
  dirs.push(d);
  for (const [name, body] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(d, name)), { recursive: true });
    writeFileSync(path.join(d, name), body);
  }
  return d;
}
function run(d: string): { code: number; out: string } {
  try {
    return { code: 0, out: execFileSync(process.execPath, [SCRIPT, d], { encoding: 'utf8', stdio: 'pipe' }) };
  } catch (e) {
    const x = e as { status: number; stderr: string };
    return { code: x.status, out: x.stderr };
  }
}
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

const CLEAN = { 'index.html': '<!doctype html><title>TriagePilot</title>', 'assets/index-abc.js': 'console.log("app")', 'assets/login-page-x.js': 'export const a=1' };

describe('check-prod-bundle', () => {
  it('accepts a clean bundle', () => {
    const r = run(dist(CLEAN));
    expect(r.code).toBe(0);
    expect(r.out).toContain('is clean');
  });
  it.each([
    ['the MSW service worker file', { 'mockServiceWorker.js': '/* Mock Service Worker */' }, 'mockServiceWorker.js'],
    ['a mock-idp chunk', { 'assets/mock-idp-T7tBrmvW.js': 'x' }, 'mock-idp'],
    ['a demo-accounts chunk', { 'assets/demo-accounts-1.js': 'x' }, 'demo-accounts'],
    ['the demo password', { 'assets/a.js': 'hint:"demo1234"' }, 'demo1234'],
    ['a demo login', { 'assets/a.js': 'email:"customer@acme.test"' }, 'customer@acme.test'],
    ['the demo accounts panel', { 'assets/a.js': 'children:"Demo accounts"' }, 'Demo accounts'],
    ['the MSW setup call', { 'assets/a.js': 'setupWorker(...h)' }, 'setupWorker'],
    ['the demo switch', { 'assets/a.js': 'localStorage.setItem("tp_mock_degraded","1")' }, 'tp_mock_degraded'],
    ['a source map that bundles a mock module', { 'assets/a.js.map': '{"sources":["../../src/mocks/handlers.ts"]}' }, 'src/mocks'],
    ['a source map that bundles MSW', { 'assets/a.js.map': '{"sources":["../../node_modules/msw/lib/index.js"]}' }, 'msw'],
  ])('rejects %s', (_n, extra, needle) => {
    const r = run(dist({ ...CLEAN, ...extra }));
    expect(r.code).toBe(1);
    expect(r.out).toContain(needle);
  });
  it('does not treat guarded source text inside a clean source map as a leak', () => {
    // the map embeds palette.tsx, whose mock-only branch the build removed from the JavaScript
    const map = '{"sources":["../../src/app/palette.tsx"],"sourcesContent":["localStorage.getItem(\\"tp_mock_degraded\\")"]}';
    expect(run(dist({ ...CLEAN, 'assets/a.js.map': map })).code).toBe(0);
  });
  it('rejects an empty directory (wrong path)', () => {
    expect(run(dist({})).code).toBe(1);
  });
});
