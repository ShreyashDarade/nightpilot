import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from '@tanstack/react-router';
import { ArrowLeft, ArrowRight, BookOpenText, Copy, Download, FileX } from 'lucide-react';
import { Fragment, useState } from 'react';
import { Panel, PageHeader } from '@/components/panel';
import { Button } from '@/components/ui/button';
import { EmptyState, LoadingRows } from '@/components/ui/feedback';
import { DEVELOPER_DOCS, developerDoc, docUrl, inlineText, isMarkdownResponse, parseMarkdown, resolveLink, type Block, type Inline } from '@/lib/domain/markdown';

/** Fetches one tutorial file; anything that is not the Markdown file (a missing file answered with the console's own page) is an error, never shown as the tutorial. */
async function loadDoc(slug: string): Promise<Block[]> {
  const r = await fetch(docUrl(slug), { cache: 'no-cache' });
  const text = await r.text();
  if (!isMarkdownResponse(r.ok, r.headers.get('content-type'), text)) throw new Error(`The tutorial file answered ${r.status} and is not a tutorial.`);
  return parseMarkdown(text);
}

function Inlines({ items }: { items: Inline[] }) {
  return (
    <>
      {items.map((x, i) => {
        if (x.kind === 'text') return <Fragment key={i}>{x.text}</Fragment>;
        if (x.kind === 'code') return <code key={i} className="rounded bg-fg/[0.07] px-1 py-0.5 font-mono text-[0.85em] [overflow-wrap:anywhere]">{x.text}</code>;
        if (x.kind === 'strong') return <strong key={i} className="font-semibold text-fg"><Inlines items={x.children} /></strong>;
        if (x.kind === 'em') return <em key={i}><Inlines items={x.children} /></em>;
        const r = resolveLink(x.href);
        if (r.kind === 'doc') return <Link key={i} to={r.to as never} className="text-cyan-text underline"><Inlines items={x.children} /></Link>;
        if (r.kind === 'file') return <a key={i} href={r.href} download className="text-cyan-text underline"><Inlines items={x.children} /></a>;
        if (r.kind === 'external') return <a key={i} href={r.href} target="_blank" rel="noopener noreferrer" className="text-cyan-text underline"><Inlines items={x.children} /></a>;
        if (r.kind === 'anchor') return <a key={i} href={r.href} className="text-cyan-text underline"><Inlines items={x.children} /></a>;
        return <span key={i} title="This link is not included in the console">{inlineText(x.children)}</span>;
      })}
    </>
  );
}

function CodeBlock({ lang, text }: { lang: string; text: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try { await navigator.clipboard.writeText(text); setCopied(true); window.setTimeout(() => setCopied(false), 1500); } catch { /* the text is selectable by hand */ }
  }
  return (
    <div className="rounded-lg border border-line/20 bg-void/50">
      <div className="flex items-center justify-between border-b border-line/15 px-3 py-1">
        <span className="font-mono text-[11px] text-subtle">{lang || 'text'}</span>
        <Button size="xs" variant="ghost" onClick={() => void copy()} aria-label={`Copy this ${lang || 'text'} block`}><Copy className="h-3 w-3" aria-hidden /> {copied ? 'Copied' : 'Copy'}</Button>
      </div>
      <pre tabIndex={0} role="region" aria-label={`${lang || 'text'} example`} className="max-h-[28rem] overflow-auto whitespace-pre p-3 font-mono text-xs" data-testid="doc-code">{text}</pre>
    </div>
  );
}

function Blocks({ blocks }: { blocks: Block[] }) {
  return (
    <div className="space-y-4 text-sm">
      {blocks.map((b, i) => {
        if (b.kind === 'heading') {
          const cls = b.level === 1 ? 'font-display text-xl font-semibold' : b.level === 2 ? 'mt-2 font-display text-lg font-semibold' : 'font-display text-base font-semibold';
          const Tag = (b.level === 1 ? 'h2' : b.level === 2 ? 'h3' : 'h4') as 'h2' | 'h3' | 'h4';
          return <Tag key={i} id={b.id} className={cls}><Inlines items={b.inline} /></Tag>;
        }
        if (b.kind === 'paragraph') return <p key={i} className="text-muted [overflow-wrap:anywhere]"><Inlines items={b.inline} /></p>;
        if (b.kind === 'list') {
          const Tag = b.ordered ? 'ol' : 'ul';
          return <Tag key={i} className={`${b.ordered ? 'list-decimal' : 'list-disc'} space-y-1 pl-6 text-muted`}>{b.items.map((it, n) => <li key={n}><Inlines items={it} /></li>)}</Tag>;
        }
        if (b.kind === 'table') {
          return (
            <div key={i} className="overflow-x-auto rounded-lg border border-line/20">
              <table className="w-full text-left text-sm">
                <thead><tr className="border-b border-line/20">{b.header.map((h, n) => <th key={n} scope="col" className="label-caps px-3 py-2 font-medium"><Inlines items={h} /></th>)}</tr></thead>
                <tbody>{b.rows.map((r, n) => <tr key={n} className="border-b border-line/10 align-top">{r.map((c, k) => <td key={k} className="px-3 py-2 text-muted [overflow-wrap:anywhere]"><Inlines items={c} /></td>)}</tr>)}</tbody>
              </table>
            </div>
          );
        }
        return <CodeBlock key={i} lang={b.lang} text={b.text} />;
      })}
    </div>
  );
}

const SCRIPTS = [
  { file: 'signed_ingest.py', what: 'Send a signed batch of events (HMAC).' },
  { file: 'webhook_verifier.py', what: 'Verify a TriagePilot webhook: signature, time window, duplicate delivery.' },
  { file: 'docker_events_replay.py', what: 'Replay recorded Docker events into the ingest.' },
];

/** A developer tutorial (text, runnable examples, no video): the Markdown file shipped next to the console, rendered as page elements. `docId` "index" is the overview. */
export function DeveloperDocPage() {
  const { docId } = useParams({ strict: false }) as { docId?: string };
  const slug = docId ?? 'index';
  const meta = developerDoc(slug);
  const known = slug === 'index' || !!meta;
  const q = useQuery({ queryKey: ['developer-doc', slug] as const, queryFn: () => loadDoc(slug), enabled: known, staleTime: 60_000, retry: 0 });
  const i = DEVELOPER_DOCS.findIndex((d) => d.slug === slug);
  const prev = i > 0 ? DEVELOPER_DOCS[i - 1] : undefined;
  const next = i >= 0 ? DEVELOPER_DOCS[i + 1] : undefined;
  if (!known) {
    return (
      <>
        <PageHeader eyebrow="Help" title="Developer tutorials" />
        <div className="glass"><EmptyState icon={FileX} title="No such tutorial" action={<Link to="/tutorials" className="text-sm font-medium text-cyan-text hover:underline">Back to all tutorials</Link>}>There is no developer tutorial called &ldquo;{slug}&rdquo;.</EmptyState></div>
      </>
    );
  }
  return (
    <>
      <PageHeader eyebrow="Developer tutorial" title={meta?.title ?? 'Developer tutorials'} subtitle={meta?.summary ?? 'Five hands-on tutorials for people who connect to TriagePilot from code. Every example was run against a real API process and shows its real output.'}
        actions={<Link to="/tutorials" className="inline-flex items-center gap-1 text-sm font-medium text-cyan-text hover:underline"><ArrowLeft className="h-4 w-4" aria-hidden /> All tutorials</Link>} />
      <div className="space-y-4">
        <Panel title="Tutorial" icon={BookOpenText} id="developer-doc">
          {q.isLoading ? <LoadingRows rows={6} /> : q.isError || !q.data ? (
            <p role="alert" className="text-sm" data-testid="doc-unavailable">This tutorial could not be loaded, so nothing is shown in its place. {q.error instanceof Error ? q.error.message : ''}</p>
          ) : <Blocks blocks={q.data} />}
        </Panel>
        {slug === 'index' && (
          <Panel title="Scripts" icon={Download} id="developer-scripts">
            <p className="mb-2 text-sm text-muted">Python standard library only. Download, read, then run them with your own address and credentials from environment variables.</p>
            <ul className="space-y-1 text-sm">
              {SCRIPTS.map((s) => <li key={s.file}><a href={`/tutorial-docs/scripts/${s.file}`} download className="font-mono text-cyan-text underline">{s.file}</a> <span className="text-muted">{s.what}</span></li>)}
            </ul>
          </Panel>
        )}
        <nav aria-label="Other developer tutorials" className="flex flex-wrap items-center justify-between gap-3 text-sm">
          {prev ? <Link to="/tutorials/docs/$docId" params={{ docId: prev.slug }} className="inline-flex items-center gap-1 text-cyan-text hover:underline"><ArrowLeft className="h-4 w-4" aria-hidden /> {prev.title}</Link> : <span />}
          {next ? <Link to="/tutorials/docs/$docId" params={{ docId: next.slug }} className="inline-flex items-center gap-1 text-cyan-text hover:underline">{next.title} <ArrowRight className="h-4 w-4" aria-hidden /></Link> : <span />}
        </nav>
      </div>
    </>
  );
}
