import { BookOpenText, Eye, FileText, Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { useKnowledgeDoc, useKnowledgeDocs, useKnowledgeMutations } from '@/api/hooks/knowledge';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { denyReason } from '@/lib/auth/permissions';
import { useIntentKey } from '@/lib/domain/intent';
import { KNOWLEDGE_KINDS, MAX_TEXT, charCount, createIssues, existingIdFromConflict, kindLabel, parseMetadata, shortSha, type KnowledgeDoc, type KnowledgeKind } from '@/lib/domain/knowledge-docs';

const numFmt = (n: number) => n.toLocaleString('en-US');

/** The document as stored. The text is shown as plain text in a monospace block: never rendered as HTML or markdown. */
function ViewDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useKnowledgeDoc(id);
  const d = q.data;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={d?.title ?? 'Knowledge document'} description={d ? `${kindLabel(d.kind)} · ${d.scope === 'global' ? 'shared with every tenant, read-only' : 'this tenant'}` : undefined} width="max-w-3xl">
      {q.isLoading ? <LoadingRows rows={4} /> : q.isError || !d ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : (
        <div className="space-y-3">
          <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-sm sm:grid-cols-2">
            <div><dt className="label-caps">ID</dt><dd className="font-mono text-xs">{d.id}</dd></div>
            <div><dt className="label-caps">Added</dt><dd><Time iso={d.created_at} />{d.created_by ? <> by <span className="font-mono text-xs">{d.created_by}</span></> : null}</dd></div>
            <div className="sm:col-span-2"><dt className="label-caps">SHA-256 of the text</dt><dd className="break-all font-mono text-xs" data-testid="knowledge-doc-sha">{d.text_sha256}</dd></div>
          </dl>
          {Object.keys(d.metadata).length > 0 && (
            <section aria-label="Metadata">
              <h4 className="label-caps mb-1">Metadata</h4>
              <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-words rounded bg-void/60 p-2 font-mono text-[11px]">{JSON.stringify(d.metadata, null, 2)}</pre>
            </section>
          )}
          <section aria-label="Document text">
            <h4 className="label-caps mb-1">Text <span className="normal-case text-subtle">({numFmt(charCount(d.text))} characters, shown as plain text)</span></h4>
            <pre data-testid="knowledge-doc-text" className="max-h-[50vh] overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line/20 bg-void/60 p-3 font-mono text-xs text-fg">{d.text}</pre>
          </section>
        </div>
      )}
    </Dialog>
  );
}

function AddDialog({ onClose, onOpenExisting }: { onClose: () => void; onOpenExisting: (id: string) => void }) {
  const m = useKnowledgeMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [title, setTitle] = useState('');
  const [kind, setKind] = useState<KnowledgeKind>('runbook');
  const [text, setText] = useState('');
  const [metadata, setMetadata] = useState('');
  const [existingId, setExistingId] = useState<string | null>(null);
  const [touched, setTouched] = useState(false);
  const draft = { title, text, kind, metadata };
  const issues = createIssues(draft);
  const count = charCount(text);
  const valid = !issues.title && !issues.text && !issues.metadata;

  async function save() {
    setTouched(true);
    const md = parseMetadata(metadata);
    if (!valid || !md.ok) return;
    try {
      const doc = await m.create.mutateAsync({ draft, metadata: md.value, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'Document added', description: `${doc.title} is now available to the investigation search. The change is audited.` });
      onClose();
    } catch (e) {
      const id = existingIdFromConflict(e);
      if (id) {
        intent.reset();
        setExistingId(id);
      } else fromError(e, 'Could not add the document');
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Add a knowledge document" width="max-w-2xl"
      description="Runbooks and reference text the investigation search can retrieve and cite. Each text is stored once per tenant."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.create.isPending} disabled={touched && !valid}>Add document</Button></>}>
      <form className="space-y-3" onSubmit={(e) => e.preventDefault()}>
        {existingId && (
          <div role="alert" className="flex flex-wrap items-center gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm">
            <Pill tone="warn" icon={FileText}>Already loaded</Pill>
            <span className="text-muted">A document with exactly this text is already in this tenant.</span>
            <Button size="xs" variant="outline" className="ml-auto" onClick={() => onOpenExisting(existingId)}>Open the existing document</Button>
          </div>
        )}
        <Field label="Title" error={touched ? issues.title : null}>{(p) => <Input {...p} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Contain a compromised Linux host" />}</Field>
        <Field label="Kind">{(p) => <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as KnowledgeKind)}>{KNOWLEDGE_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}</Select>}</Field>
        <div>
          <Field label="Text" error={touched ? issues.text : null}>{(p) => <Textarea {...p} value={text} onChange={(e) => { setText(e.target.value); setExistingId(null); }} spellCheck={false} className="min-h-[200px] font-mono text-xs" />}</Field>
          <p className={`mt-1 text-xs ${count > MAX_TEXT ? 'text-sev-critical' : 'text-subtle'}`} data-testid="knowledge-char-count">{numFmt(count)} / {numFmt(MAX_TEXT)} characters{count > MAX_TEXT ? ' (over the limit)' : ''}</p>
        </div>
        <Field label="Metadata (optional JSON object)" hint='For example {"source": "MITRE ATT&CK v20", "tags": ["execution"]}. At most 8 KB.' error={issues.metadata && metadata.trim() ? issues.metadata : null}>
          {(p) => <Textarea {...p} value={metadata} onChange={(e) => setMetadata(e.target.value)} spellCheck={false} className="min-h-[64px] font-mono text-xs" />}
        </Field>
      </form>
    </Dialog>
  );
}

function DeleteDialog({ doc, onClose }: { doc: KnowledgeDoc; onClose: () => void }) {
  const m = useKnowledgeMutations();
  const { toast, fromError } = useToast();
  async function remove() {
    try {
      await m.remove.mutateAsync(doc.id);
      toast({ tone: 'success', title: 'Document deleted', description: `${doc.title} is no longer searchable. The change is audited.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not delete the document');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Delete this document?" description={`“${doc.title}” will stop appearing in investigation searches. This cannot be undone.`}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="danger" onClick={() => void remove()} loading={m.remove.isPending}><Trash2 className="h-4 w-4" aria-hidden /> Delete document</Button></>} />
  );
}

export function KnowledgePage() {
  const s = useSession();
  const allowed = s.can('manageKnowledge');
  const [kind, setKind] = useState<KnowledgeKind | ''>('');
  const q = useKnowledgeDocs(kind, allowed);
  const [adding, setAdding] = useState(false);
  const [viewId, setViewId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<KnowledgeDoc | null>(null);
  if (s.me && !allowed) return <><PageHeader eyebrow="Administration" title="Knowledge documents" /><div className="glass"><EmptyState icon={BookOpenText} title="Restricted">{denyReason.manageKnowledge}</EmptyState></div></>;
  const rows = q.data?.pages.flatMap((p) => p.rows) ?? [];
  return (
    <>
      <PageHeader eyebrow="Administration" title="Knowledge documents"
        subtitle="Runbooks, approved case notes and reference text that the investigation search retrieves and cites."
        actions={<Button variant="primary" onClick={() => setAdding(true)}><Plus className="h-4 w-4" aria-hidden /> Add document</Button>} />
      <Panel title={`Documents${q.data ? ` (${rows.length}${q.hasNextPage ? '+' : ''})` : ''}`} icon={BookOpenText} bodyClassName="p-0"
        actions={
          <label className="flex items-center gap-2 text-xs text-muted">
            Kind
            <Select value={kind} onChange={(e) => setKind(e.target.value as KnowledgeKind | '')} className="h-8 w-40 py-1 text-xs">
              <option value="">All kinds</option>
              {KNOWLEDGE_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
            </Select>
          </label>
        }>
        <p className="border-b border-line/15 px-4 py-2 text-xs text-muted">Documents marked <strong className="text-fg">Shared</strong> are provided to every tenant by the platform operator: you can read them but not change or delete them. Your own documents can be viewed and deleted.</p>
        {q.isLoading || !s.me ? <LoadingRows className="p-4" rows={4} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? (
          <EmptyState icon={BookOpenText} title="No knowledge documents" action={<Button variant="primary" size="sm" onClick={() => setAdding(true)}><Plus className="h-3.5 w-3.5" aria-hidden /> Add document</Button>}>
            {kind ? 'No documents of this kind yet.' : 'Add a runbook or reference text so investigations can cite it.'}
          </EmptyState>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] text-sm" aria-label="Knowledge documents">
                <thead><tr className="border-b border-line/20 text-left">{['Title', 'Kind', 'Scope', 'Created', 'SHA-256', ''].map((h) => <th key={h || 'actions'} scope="col" className="label-caps px-4 py-2 font-medium">{h || <span className="sr-only">Actions</span>}</th>)}</tr></thead>
                <tbody>
                  {rows.map((d) => (
                    <tr key={d.id} className="border-b border-line/10 align-middle" data-doc-id={d.id}>
                      <td className="max-w-[26rem] px-4 py-2"><span className="block truncate font-medium" title={d.title}>{d.title}</span><span className="block font-mono text-[11px] text-subtle">{d.id}</span></td>
                      <td className="px-4 py-2"><Pill>{kindLabel(d.kind)}</Pill></td>
                      <td className="px-4 py-2">{d.scope === 'global' ? <Pill tone="violet" title="Provided to every tenant by the platform operator; read-only here.">Shared</Pill> : <Pill tone="cyan">This tenant</Pill>}</td>
                      <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={d.created_at} /></td>
                      <td className="px-4 py-2 font-mono text-xs" title={d.text_sha256}>{shortSha(d.text_sha256)}</td>
                      <td className="whitespace-nowrap px-4 py-2 text-right">
                        <Button size="xs" variant="ghost" onClick={() => setViewId(d.id)} aria-label={`View ${d.title}`}><Eye className="h-3 w-3" aria-hidden /> View</Button>
                        {d.scope === 'tenant' && <Button size="xs" variant="ghost" onClick={() => setDeleting(d)} aria-label={`Delete ${d.title}`}><Trash2 className="h-3 w-3" aria-hidden /> Delete</Button>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {q.hasNextPage && (
              <div className="flex justify-center border-t border-line/15 p-3">
                <Button size="sm" variant="outline" onClick={() => void q.fetchNextPage()} loading={q.isFetchingNextPage}>Load more</Button>
              </div>
            )}
          </>
        )}
      </Panel>
      {adding && <AddDialog onClose={() => setAdding(false)} onOpenExisting={(id) => { setAdding(false); setViewId(id); }} />}
      {viewId && <ViewDialog id={viewId} onClose={() => setViewId(null)} />}
      {deleting && <DeleteDialog doc={deleting} onClose={() => setDeleting(null)} />}
    </>
  );
}
