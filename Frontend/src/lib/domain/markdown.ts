/**
 * A small, safe Markdown reader for the developer tutorials (public/tutorial-docs/*.md). It understands exactly what those pages use: headings, paragraphs, flat lists, tables, fenced code
 * blocks, inline code, bold, italics and links. Anything else is kept as plain text. It produces DATA, never HTML: the page renders it as React elements, so text from a file can never become
 * markup or script, and a link is only followed when its address is one the console allows (see resolveLink).
 */
export type Inline =
  | { kind: 'text'; text: string }
  | { kind: 'code'; text: string }
  | { kind: 'strong'; children: Inline[] }
  | { kind: 'em'; children: Inline[] }
  | { kind: 'link'; href: string; children: Inline[] };

export type Block =
  | { kind: 'heading'; level: 1 | 2 | 3 | 4; inline: Inline[]; id: string }
  | { kind: 'paragraph'; inline: Inline[] }
  | { kind: 'list'; ordered: boolean; items: Inline[][] }
  | { kind: 'table'; header: Inline[][]; rows: Inline[][][] }
  | { kind: 'code'; lang: string; text: string };

const NL = String.fromCharCode(10);

/** "Sign in and call the API" -> "sign-in-and-call-the-api" (the heading's anchor). */
export const slug = (s: string): string => s.toLowerCase().replace(/<[^>]*>/g, '').replace(/[^a-z0-9\s-]/g, '').trim().replace(/\s+/g, '-');

/** `code`, **bold**, *italic*, [text](address). Code spans are cut out first so nothing inside them is read as Markdown. */
export function parseInline(src: string): Inline[] {
  const out: Inline[] = [];
  let rest = src;
  const push = (text: string) => { if (text) out.push({ kind: 'text', text }); };
  // the earliest of the four constructs wins; text before it stays text
  const patterns: { re: RegExp; make: (m: RegExpExecArray) => Inline }[] = [
    { re: /`([^`]+)`/, make: (m) => ({ kind: 'code', text: m[1]! }) },
    { re: /\[([^\]]+)\]\(([^)\s]+)\)/, make: (m) => ({ kind: 'link', href: m[2]!, children: parseInline(m[1]!) }) },
    { re: /\*\*([^*]+)\*\*/, make: (m) => ({ kind: 'strong', children: parseInline(m[1]!) }) },
    { re: /(?<![*\w])\*([^*\s][^*]*?)\*(?![*\w])/, make: (m) => ({ kind: 'em', children: parseInline(m[1]!) }) },
  ];
  while (rest.length > 0) {
    let best: { index: number; m: RegExpExecArray; make: (m: RegExpExecArray) => Inline } | null = null;
    for (const p of patterns) {
      const m = p.re.exec(rest);
      if (m && (best === null || m.index < best.index)) best = { index: m.index, m, make: p.make };
    }
    if (!best) { push(rest); break; }
    push(rest.slice(0, best.index));
    out.push(best.make(best.m));
    rest = rest.slice(best.index + best.m[0].length);
  }
  return out;
}

/** The plain text of inline content (for headings' anchors and titles). */
export const inlineText = (inl: Inline[]): string => inl.map((i) => (i.kind === 'text' || i.kind === 'code' ? i.text : inlineText(i.children))).join('');

const isTableSeparator = (line: string): boolean => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(line) && line.includes('-');
const splitRow = (line: string): string[] => {
  let t = line.trim();
  if (t.startsWith('|')) t = t.slice(1);
  if (t.endsWith('|')) t = t.slice(0, -1);
  // a pipe inside a code span does not split the cell
  const cells: string[] = [];
  let cur = '';
  let inCode = false;
  for (const ch of t) {
    if (ch === '`') inCode = !inCode;
    if (ch === '|' && !inCode) { cells.push(cur.trim()); cur = ''; } else cur += ch;
  }
  cells.push(cur.trim());
  return cells;
};

/** Cuts a Markdown text into blocks. */
export function parseMarkdown(text: string): Block[] {
  const lines = text.replace(/\r\n/g, NL).split(NL);
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i]!;
    if (line.trim() === '') { i += 1; continue; }

    const fence = /^```\s*([A-Za-z0-9_+-]*)\s*$/.exec(line);
    if (fence) {
      const body: string[] = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i]!)) { body.push(lines[i]!); i += 1; }
      i += 1; // the closing fence (an unclosed block runs to the end, kept as written)
      blocks.push({ kind: 'code', lang: fence[1] ?? '', text: body.join(NL) });
      continue;
    }

    const h = /^(#{1,6})\s+(.*)$/.exec(line);
    if (h) {
      const inline = parseInline(h[2]!.trim());
      blocks.push({ kind: 'heading', level: Math.min(h[1]!.length, 4) as 1 | 2 | 3 | 4, inline, id: slug(inlineText(inline)) });
      i += 1;
      continue;
    }

    if (line.trimStart().startsWith('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1]!)) {
      const header = splitRow(line).map(parseInline);
      i += 2;
      const rows: Inline[][][] = [];
      while (i < lines.length && lines[i]!.trimStart().startsWith('|')) { rows.push(splitRow(lines[i]!).map(parseInline)); i += 1; }
      blocks.push({ kind: 'table', header, rows });
      continue;
    }

    const li = /^\s*([-*]|\d+\.)\s+(.*)$/.exec(line);
    if (li) {
      const ordered = /\d/.test(li[1]!);
      const items: Inline[][] = [];
      while (i < lines.length) {
        const m = /^\s*([-*]|\d+\.)\s+(.*)$/.exec(lines[i]!);
        if (!m || /\d/.test(m[1]!) !== ordered) break;
        let item = m[2]!;
        i += 1;
        // a continuation line is indented and is not a new item
        while (i < lines.length && /^\s{2,}\S/.test(lines[i]!) && !/^\s*([-*]|\d+\.)\s+/.test(lines[i]!)) { item += ` ${lines[i]!.trim()}`; i += 1; }
        items.push(parseInline(item));
      }
      blocks.push({ kind: 'list', ordered, items });
      continue;
    }

    // a paragraph: consecutive lines that start nothing else
    const para: string[] = [];
    while (i < lines.length && lines[i]!.trim() !== '' && !/^```/.test(lines[i]!) && !/^#{1,6}\s/.test(lines[i]!) && !lines[i]!.trimStart().startsWith('|') && !/^\s*([-*]|\d+\.)\s+/.test(lines[i]!)) { para.push(lines[i]!.trim()); i += 1; }
    if (para.length === 0) { para.push(line.trim()); i += 1; }
    blocks.push({ kind: 'paragraph', inline: parseInline(para.join(' ')) });
  }
  return blocks;
}

/**
 * Where a link in a tutorial may go. `docs` are the other tutorial pages (shown in the console), `file` are static files next to the console (scripts), `external` is an https address (opened in a
 * new tab with no opener), `anchor` stays on the page. Anything else (javascript:, data:, a path outside the tutorials, a directory) is `none`: it is shown as plain text, never as a link.
 */
export type ResolvedLink =
  | { kind: 'doc'; to: string }
  | { kind: 'file'; href: string }
  | { kind: 'external'; href: string }
  | { kind: 'anchor'; href: string }
  | { kind: 'none' };

export const DOCS_BASE = '/tutorial-docs';

export function resolveLink(href: string): ResolvedLink {
  const h = href.trim();
  if (h.startsWith('#')) return /^#[A-Za-z0-9_-]+$/.test(h) ? { kind: 'anchor', href: h } : { kind: 'none' };
  if (/^https:\/\/[^\s/]+/i.test(h)) return { kind: 'external', href: h };
  if (/^[a-z][a-z0-9+.-]*:/i.test(h) || h.startsWith('//') || h.includes('..') || h.startsWith('/')) return { kind: 'none' };
  const md = /^([A-Za-z0-9._-]+)\.md$/.exec(h);
  if (md) return { kind: 'doc', to: `/tutorials/docs/${md[1]}` };
  if (/^scripts\/[A-Za-z0-9._-]+\.(py|sh|txt)$/.test(h)) return { kind: 'file', href: `${DOCS_BASE}/${h}` };
  return { kind: 'none' };
}

/** The tutorial pages the console knows: the README is the index, the five numbered files are the tutorials. */
export const DEVELOPER_DOCS: { slug: string; title: string; summary: string }[] = [
  { slug: '01-sign-in-and-call-the-api', title: 'Sign in and call the API', summary: 'Tokens, the answer envelope, errors, paging and safe retries with Idempotency-Key.' },
  { slug: '02-send-events-and-signed-ingest', title: 'Send events, and sign them', summary: 'POST /v1/ingest/events, what the answer means, and the HMAC recipe for signed ingest in shell and Python.' },
  { slug: '03-receive-and-verify-webhooks', title: 'Receive and verify a webhook', summary: 'The signature, the 300-second window, delivery-id idempotency, and a verifier you can run.' },
  { slug: '04-set-up-the-agent-collector', title: 'Set up the agent-telemetry collector', summary: 'The ingest_service account, registering an agent, configuring the collector and checking its health.' },
  { slug: '05-query-findings-and-detectors', title: 'Query findings and detectors', summary: 'Filters (since, min_severity, category), paging with next_cursor, and tuning a detector.' },
];
export const developerDoc = (slug: string | undefined) => DEVELOPER_DOCS.find((d) => d.slug === slug);
/** The file for a slug, or the README for "index". */
export const docUrl = (slug: string): string => `${DOCS_BASE}/${slug === 'index' ? 'README' : slug}.md`;

/** Whether a response is really the markdown file: a server without it answers the console's index.html with a 200. */
export const isMarkdownResponse = (ok: boolean, contentType: string | null | undefined, text: string): boolean => ok && !/html/i.test(contentType ?? '') && /^#\s+\S/.test(text.trimStart());
