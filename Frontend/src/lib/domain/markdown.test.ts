import { spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { DEVELOPER_DOCS, docUrl, inlineText, isMarkdownResponse, parseInline, parseMarkdown, resolveLink, slug, type Block } from './markdown';

const DIR = path.resolve(process.cwd(), 'public/tutorial-docs');
const files = existsSync(DIR) ? readdirSync(DIR).filter((f) => f.endsWith('.md')).sort() : [];
const read = (f: string) => readFileSync(path.join(DIR, f), 'utf8');

describe('the Markdown reader on small inputs', () => {
  it('reads headings, paragraphs (joined lines), lists and fenced code', () => {
    const nl = String.fromCharCode(10);
    const b = parseMarkdown(['# Title', '', 'one', 'two', '', '- a', '- b `x`', '', '1. first', '2. second', '', '```bash', 'curl -s $TP_URL', '```'].join(nl));
    expect(b.map((x) => x.kind)).toEqual(['heading', 'paragraph', 'list', 'list', 'code']);
    expect(b[0]).toMatchObject({ kind: 'heading', level: 1, id: 'title' });
    expect(inlineText((b[1] as Extract<Block, { kind: 'paragraph' }>).inline)).toBe('one two');
    expect(b[2]).toMatchObject({ kind: 'list', ordered: false });
    expect(b[3]).toMatchObject({ kind: 'list', ordered: true });
    expect(b[4]).toEqual({ kind: 'code', lang: 'bash', text: 'curl -s $TP_URL' });
  });
  it('reads a table, keeps a pipe inside a code span in its cell, and keeps code exactly as written', () => {
    const nl = String.fromCharCode(10);
    const b = parseMarkdown(['| name | meaning |', '|---|---|', '| `a|b` | the **pair** |'].join(nl));
    expect(b[0]).toMatchObject({ kind: 'table' });
    const t = b[0] as Extract<Block, { kind: 'table' }>;
    expect(t.header.map(inlineText)).toEqual(['name', 'meaning']);
    expect(t.rows[0]!.map(inlineText)).toEqual(['a|b', 'the pair']);
    const code = parseMarkdown(['```text', '  indented', '# not a heading', '| not | a table |', '```'].join(nl))[0] as Extract<Block, { kind: 'code' }>;
    expect(code.text).toBe(['  indented', '# not a heading', '| not | a table |'].join(nl));
  });
  it('reads inline code, bold, italics and links, and does not read Markdown inside code', () => {
    const i = parseInline('use `**not bold**` and **bold** and *it* and [docs](02-x.md)');
    expect(i.map((x) => x.kind)).toEqual(['text', 'code', 'text', 'strong', 'text', 'em', 'text', 'link']);
    expect(i[1]).toEqual({ kind: 'code', text: '**not bold**' });
    expect(parseInline('a * b * c').map((x) => x.kind)).toEqual(['text']); // a lone asterisk is text
  });
  it('turns raw HTML into plain text: the reader produces data, never markup', () => {
    const b = parseMarkdown('<script>alert(1)</script> and <b>x</b>');
    expect(b).toEqual([{ kind: 'paragraph', inline: [{ kind: 'text', text: '<script>alert(1)</script> and <b>x</b>' }] }]);
  });
});

describe('where a link may go', () => {
  it('opens another tutorial in the console, offers scripts as files, opens https in a new tab and stays on the page for an anchor', () => {
    expect(resolveLink('03-receive-and-verify-webhooks.md')).toEqual({ kind: 'doc', to: '/tutorials/docs/03-receive-and-verify-webhooks' });
    expect(resolveLink('scripts/signed_ingest.py')).toEqual({ kind: 'file', href: '/tutorial-docs/scripts/signed_ingest.py' });
    expect(resolveLink('https://example.org/x')).toEqual({ kind: 'external', href: 'https://example.org/x' });
    expect(resolveLink('#the-request')).toEqual({ kind: 'anchor', href: '#the-request' });
  });
  it('refuses everything else: script addresses, other schemes, parent folders, absolute paths, directories', () => {
    for (const bad of ['javascript:alert(1)', 'data:text/html,x', 'http://example.org', '//evil.example/x', '../secret.md', '/etc/passwd', 'proof/', 'scripts/../x.py', 'file.exe', '#bad anchor']) {
      expect(resolveLink(bad), bad).toEqual({ kind: 'none' });
    }
  });
  it('knows the pages and the response that is really a Markdown file', () => {
    expect(docUrl('index')).toBe('/tutorial-docs/README.md');
    expect(docUrl('01-sign-in-and-call-the-api')).toBe('/tutorial-docs/01-sign-in-and-call-the-api.md');
    expect(isMarkdownResponse(true, 'text/html', '<!doctype html>')).toBe(false);
    expect(isMarkdownResponse(true, 'text/markdown', '# Title')).toBe(true);
    expect(isMarkdownResponse(true, 'text/plain', 'not markdown')).toBe(false);
    expect(isMarkdownResponse(false, 'text/markdown', '# Title')).toBe(false);
    expect(slug('Sign in & call the API!')).toBe('sign-in-call-the-api');
  });
});

describe.skipIf(files.length === 0)('the real developer tutorials (public/tutorial-docs)', () => {
  it('has the README and one file for each tutorial the console lists', () => {
    expect(files).toContain('README.md');
    for (const d of DEVELOPER_DOCS) expect(files, d.slug).toContain(`${d.slug}.md`);
  });
  it('every file starts with a title and keeps every fenced code block and table it contains', () => {
    for (const f of files) {
      const text = read(f);
      const blocks = parseMarkdown(text);
      expect(blocks[0], f).toMatchObject({ kind: 'heading', level: 1 });
      const fences = text.split(String.fromCharCode(10)).filter((l) => /^```/.test(l)).length;
      expect(fences % 2, `${f} has an unclosed code fence`).toBe(0);
      expect(blocks.filter((b) => b.kind === 'code').length, f).toBe(fences / 2);
      const outsideCode = text.replace(/```[\s\S]*?```/g, '').split(String.fromCharCode(10));
      const tableStarts = outsideCode.filter((l, i, arr) => l.startsWith('|') && !(arr[i - 1] ?? '').startsWith('|')).length;
      expect(blocks.filter((b) => b.kind === 'table').length, `${f}: every table is read as a table`).toBe(tableStarts);
    }
  });
  it('every link in every file resolves to a file that is shipped or to a page the console shows; nothing is a script address', () => {
    const shipped = new Set(files.map((f) => f.replace(/\.md$/, '')));
    const walk = (inl: ReturnType<typeof parseInline>, out: string[]) => { for (const x of inl) { if (x.kind === 'link') { out.push(x.href); walk(x.children, out); } else if (x.kind === 'strong' || x.kind === 'em') walk(x.children, out); } };
    for (const f of files) {
      const hrefs: string[] = [];
      for (const b of parseMarkdown(read(f))) {
        if (b.kind === 'paragraph' || b.kind === 'heading') walk(b.inline, hrefs);
        if (b.kind === 'list') b.items.forEach((it) => walk(it, hrefs));
        if (b.kind === 'table') [b.header, ...b.rows].forEach((r) => r.forEach((c) => walk(c, hrefs)));
      }
      for (const h of hrefs) {
        const r = resolveLink(h);
        if (r.kind === 'doc') expect(shipped.has(r.to.split('/').pop()!), `${f} -> ${h}`).toBe(true);
        else if (r.kind === 'file') expect(existsSync(path.join(DIR, h)), `${f} -> ${h}`).toBe(true);
        else if (r.kind === 'none') expect(h, `${f} has a link the console cannot follow`).toBe('proof/'); // the proof outputs are not shipped: that one link shows as plain text
      }
    }
  });
  it('no file contains anything that looks like a secret or a real token', () => {
    const secretish = /eyJ[A-Za-z0-9_-]{10,}|tpscim\.|sk-[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|BEGIN (RSA|PRIVATE|OPENSSH)|AKIA[0-9A-Z]{12,}|xox[bp]-|[0-9a-f]{64}/;
    const scripts = existsSync(path.join(DIR, 'scripts')) ? readdirSync(path.join(DIR, 'scripts')).map((f) => `scripts/${f}`) : [];
    for (const f of [...files, ...scripts]) expect(secretish.test(readFileSync(path.join(DIR, f), 'utf8')), f).toBe(false);
  });
});

describe.skipIf(files.length === 0)('shipping and correctness of the developer tutorials', () => {
  it('git does not ignore any shipped tutorial file (the root .gitignore ignores *.md: an exception is needed, or a build from a commit would not contain them)', () => {
    const probe = spawnSync('git', ['--version'], { encoding: 'utf8' });
    if (probe.status !== 0) return; // no git on this machine: nothing to check here
    const names = [...files.map((f) => `public/tutorial-docs/${f}`), ...readdirSync(path.join(DIR, 'scripts')).map((f) => `public/tutorial-docs/scripts/${f}`)];
    for (const n of names) {
      const r = spawnSync('git', ['check-ignore', '-q', n], { cwd: process.cwd(), encoding: 'utf8' });
      expect(r.status, `${n} is ignored by git (exit ${r.status}; 1 means not ignored)`).toBe(1);
    }
  });

  it('the signing recipe of tutorial 2 signs exactly the bytes curl sends, even when the file ends in a newline', () => {
    const text = read('02-send-events-and-signed-ingest.md');
    const block = parseMarkdown(text).find((b) => b.kind === 'code' && b.text.includes('openssl dgst')) as Extract<Block, { kind: 'code' }> | undefined;
    expect(block, 'the recipe block').toBeTruthy();
    const sigLine = block!.text.split(String.fromCharCode(10)).find((l) => l.startsWith('sig='));
    expect(sigLine, 'the sig= line of the recipe').toBeTruthy();
    const has = spawnSync('bash', ['-c', 'command -v openssl'], { encoding: 'utf8' });
    if (has.status !== 0) return; // no bash or openssl here: the Linux CI runs it
    const dir = mkdtempSync(path.join(tmpdir(), 'tp-sig-'));
    try {
      const nl = String.fromCharCode(10);
      const body = `{"source":"agent","events":[{"id":"a"}]}${nl}`; // the file ends with a newline, as every editor saves it
      writeFileSync(path.join(dir, 'ingest.json'), body);
      const ts = '1700000000';
      const secret = 'tutorial-test-secret';
      const run = spawnSync('bash', ['-c', `ts=${ts}; TP_SIGNING_SECRET=${secret}; ${sigLine}; printf '%s' "$sig"`], { cwd: dir, encoding: 'utf8' });
      expect(run.status, run.stderr).toBe(0);
      const expected = createHmac('sha256', secret).update(Buffer.concat([Buffer.from(`${ts}.`), readFileSync(path.join(dir, 'ingest.json'))])).digest('hex');
      expect(run.stdout.trim()).toBe(expected);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('tutorial 5 no longer shows a count the API does not return, and says the examples show the content of data', () => {
    const t = read('05-query-findings-and-detectors.md');
    expect(t).not.toContain('"count"');
    expect(t).toContain('show the content of `data`');
  });
});
