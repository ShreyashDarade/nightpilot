import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { isNoticesFile, looksTabular, mitreSection, splitNotices } from './notices';

/** The repository's own THIRD_PARTY_NOTICES.txt, the file the web image serves. It lives outside Frontend/, so the real-file tests skip when it is absent (the console built alone). */
const FILE = path.resolve(process.cwd(), '../THIRD_PARTY_NOTICES.txt');
const have = existsSync(FILE);

describe.skipIf(!have)('the real THIRD_PARTY_NOTICES.txt', () => {
  const text = () => readFileSync(FILE, 'utf8');
  it('is recognised as the notices file and cut into its numbered sections in order', () => {
    expect(isNoticesFile(text(), 'text/plain; charset=utf-8')).toBe(true);
    const n = splitNotices(text());
    expect(n.sections.length).toBeGreaterThanOrEqual(7);
    expect(n.sections.map((s) => s.number)).toEqual(n.sections.map((_, i) => i + 1));
    expect(n.sections[0]!.title).toMatch(/BUNDLED CONTAINER IMAGES/);
    expect(n.preface).toContain('THIRD-PARTY NOTICES');
  });
  it('keeps every character of the text: nothing is dropped or reworded when it is cut up', () => {
    const t = text().replace(/\r\n/g, '\n');
    const n = splitNotices(t);
    const squeeze = (s: string) => s.replace(/\s+/g, '');
    const rejoined = squeeze(n.preface) + n.sections.map((s) => squeeze(`${s.number}. ${s.title}`) + squeeze(s.body)).join('');
    // the "====" underline of each heading is the only text the view leaves out
    expect(squeeze(t).replace(/=+/g, '')).toBe(rejoined.replace(/=+/g, ''));
  });
  it('finds the section with MITRE ATT&CK and its copyright designation', () => {
    const m = mitreSection(splitNotices(text()))!;
    expect(m).toBeTruthy();
    expect(m.body).toContain('MITRE ATT&CK');
    expect(m.body).toMatch(/The MITRE Corporation/);
  });
});

describe('what is accepted as the notices file', () => {
  it('refuses the console\'s own index.html that a server returns for a missing file, and anything not starting with the title line', () => {
    expect(isNoticesFile('<!doctype html><html><body>TriagePilot</body></html>', 'text/html')).toBe(false);
    expect(isNoticesFile('TRIAGEPILOT AI - THIRD-PARTY NOTICES\n1. A\n==\nx', 'text/html; charset=utf-8')).toBe(false);
    expect(isNoticesFile('something else\n1. A\n==\nx', 'text/plain')).toBe(false);
    expect(isNoticesFile('', 'text/plain')).toBe(false);
  });
  it('needs at least one numbered section', () => {
    expect(isNoticesFile('TRIAGEPILOT AI - THIRD-PARTY NOTICES\njust a title', 'text/plain')).toBe(false);
    expect(isNoticesFile('TRIAGEPILOT AI - THIRD-PARTY NOTICES\n\n1. FIRST\n=====\nbody', 'text/plain')).toBe(true);
  });
  it('handles Windows line endings and reports no section when there is no heading', () => {
    const n = splitNotices('TRIAGEPILOT AI - THIRD-PARTY NOTICES\r\n\r\n1. FIRST\r\n=====\r\nbody one\r\n\r\n2. SECOND\r\n=====\r\nbody two\r\n');
    expect(n.sections.map((s) => `${s.number}:${s.title}:${s.body}`)).toEqual(['1:FIRST:body one', '2:SECOND:body two']);
    expect(splitNotices('no headings here').sections).toEqual([]);
  });
});

describe('tabular or prose', () => {
  it('a table with aligned columns is tabular; indented prose is not', () => {
    const nl = String.fromCharCode(10);
    expect(looksTabular(['image            licence      flag', 'redis:7          BSD-3        none', 'postgres:16      PostgreSQL   none'].join(nl))).toBe(true);
    expect(looksTabular(['  MITRE data is used under its terms,', '  which require the notice to be reproduced', '  with every copy.'].join(nl))).toBe(false);
    expect(looksTabular('')).toBe(false);
  });
  it.skipIf(!have)('in the real file, the package tables (sections 2 and 3) are tabular and the container entries and the MITRE section are prose', () => {
    const n = splitNotices(readFileSync(FILE, 'utf8'));
    expect(looksTabular(n.sections[0]!.body)).toBe(false);
    expect(looksTabular(n.sections[1]!.body)).toBe(true);
    expect(looksTabular(n.sections[2]!.body)).toBe(true);
    expect(looksTabular(mitreSection(n)!.body)).toBe(false);
  });
});
