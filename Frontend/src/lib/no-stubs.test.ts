import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

/** No "coming soon" stubs in front of clients: a tab, badge or empty state that promises a feature the release does not have is removed, not hidden behind a "Soon" label. */
const ROOT = join(__dirname, '..');
const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) return files(p);
    return /\.(tsx?|css)$/.test(f) && !/\.test\./.test(f) ? [p] : [];
  });

describe('the console has no coming-soon stubs', () => {
  const src = files(ROOT).map((p) => ({ p: p.slice(ROOT.length + 1).replace(/\\/g, '/'), text: readFileSync(p, 'utf8') }));

  it('has no "coming soon" wording', () => {
    expect(src.filter((f) => /coming soon/i.test(f.text)).map((f) => f.p)).toEqual([]);
  });

  it('has no "Soon" badge', () => {
    expect(src.filter((f) => /<[^>]*>\s*Soon\s*</.test(f.text)).map((f) => f.p)).toEqual([]);
  });

  it('has no Playbooks tab on the approval queue', () => {
    const page = src.find((f) => f.p === 'features/automation/automation-page.tsx')!;
    expect(page.text).not.toMatch(/playbooks/i);
  });
});
