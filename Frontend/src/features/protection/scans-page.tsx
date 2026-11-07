import { Link, useNavigate } from '@tanstack/react-router';
import { Archive, GitBranch, History, Link2, ScanSearch, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { useScanMutations, useScans } from '@/api/hooks/detectors';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { denyReason } from '@/lib/auth/permissions';
import { useIntentKey } from '@/lib/domain/intent';
import { archiveIssue, repoUrlIssue, scanStatusMeta, scanSummaryLine, type Scan } from '@/lib/domain/detectors';

const numFmt = (n: number) => n.toLocaleString('en-US');

/** The repository address or the archive file name the scan was started from. */
const sourceText = (s: Scan['source']) => s.value;

function SubmitPanel() {
  const navigate = useNavigate();
  const m = useScanMutations();
  const { fromError } = useToast();
  const urlIntent = useIntentKey();
  const fileIntent = useIntentKey();
  const [url, setUrl] = useState('');
  const [urlTouched, setUrlTouched] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [fileTouched, setFileTouched] = useState(false);
  const urlError = urlTouched ? repoUrlIssue(url) : null;
  const fileError = fileTouched ? (file ? archiveIssue(file.name) : 'Choose a .zip or .tar.gz file.') : null;

  async function scanUrl() {
    setUrlTouched(true);
    if (repoUrlIssue(url)) return;
    try {
      const scan = await m.startUrl.mutateAsync({ url: url.trim(), key: urlIntent.key });
      urlIntent.reset();
      await navigate({ to: '/protection/scans/$scanId', params: { scanId: scan.id } });
    } catch (e) {
      fromError(e, 'Could not start the scan');
    }
  }

  async function scanFile() {
    setFileTouched(true);
    if (!file || archiveIssue(file.name)) return;
    try {
      const scan = await m.startArchive.mutateAsync({ file, key: fileIntent.key });
      fileIntent.reset();
      await navigate({ to: '/protection/scans/$scanId', params: { scanId: scan.id } });
    } catch (e) {
      fromError(e, 'Could not start the scan');
    }
  }

  return (
    <Panel title="Scan a repository" icon={ScanSearch} id="scan-submit">
      <p className="mb-4 text-sm text-muted">Choose one of the two ways below. Both run the same checks.</p>
      <div className="grid gap-4 lg:grid-cols-2">
        <form className="space-y-3 rounded-lg border border-line/20 p-4" aria-label="Scan a git address" onSubmit={(e) => { e.preventDefault(); void scanUrl(); }} noValidate>
          <h3 className="flex items-center gap-2 text-sm font-semibold"><Link2 className="h-4 w-4 text-cyan-text" aria-hidden /> Option 1: a web address</h3>
          <Field label="Repository address (https)" hint="For example https://github.com/owner/project.git. Only https:// addresses are accepted." error={urlError}>
            {(p) => <Input {...p} type="url" inputMode="url" autoComplete="off" spellCheck={false} value={url} onChange={(e) => setUrl(e.target.value)} onBlur={() => url && setUrlTouched(true)} placeholder="https://github.com/owner/project.git" />}
          </Field>
          <Button type="submit" variant="primary" loading={m.startUrl.isPending} disabled={m.startArchive.isPending}><GitBranch className="h-4 w-4" aria-hidden /> Scan this address</Button>
        </form>
        <form className="space-y-3 rounded-lg border border-line/20 p-4" aria-label="Scan an archive file" onSubmit={(e) => { e.preventDefault(); void scanFile(); }} noValidate>
          <h3 className="flex items-center gap-2 text-sm font-semibold"><Archive className="h-4 w-4 text-cyan-text" aria-hidden /> Option 2: a file from your computer</h3>
          <Field label="Repository archive (.zip or .tar.gz)" hint="A zip or tar.gz of the repository. Very large files are refused." error={fileError}>
            {(p) => (
              <Input {...p} type="file" accept=".zip,.tar.gz,.tgz" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setFileTouched(true); }} />
            )}
          </Field>
          <Button type="submit" variant="primary" loading={m.startArchive.isPending} disabled={m.startUrl.isPending}><Archive className="h-4 w-4" aria-hidden /> Scan this file</Button>
        </form>
      </div>
    </Panel>
  );
}

function RecentScans() {
  const q = useScans();
  const rows = q.data ?? [];
  return (
    <Panel title={`Recent scans${q.data ? ` (${rows.length})` : ''}`} icon={History} bodyClassName="p-0" id="scan-recent">
      {q.isLoading ? <LoadingRows className="p-4" rows={4} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? (
        <EmptyState icon={ScanSearch} title="No scans yet">No scans yet. Submit a repository above.</EmptyState>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px] text-sm" aria-label="Recent scans">
            <thead><tr className="border-b border-line/20 text-left">{['When', 'Source', 'Status', 'Result', 'Files scanned', 'Started by'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {rows.map((s) => {
                const sm = scanStatusMeta(s.status);
                return (
                  <tr key={s.id} className="border-b border-line/10 align-middle" data-scan-id={s.id}>
                    <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={s.created_at} /></td>
                    <td className="max-w-[24rem] px-4 py-2">
                      <Link to="/protection/scans/$scanId" params={{ scanId: s.id }} className="block truncate font-medium text-cyan-text hover:underline" title={sourceText(s.source)}>{sourceText(s.source)}</Link>
                      <span className="block text-[11px] text-subtle">{s.source.kind === 'git' ? 'Git address' : 'Uploaded archive'}</span>
                    </td>
                    <td className="px-4 py-2"><Pill tone={sm.tone}>{sm.label}</Pill></td>
                    <td className="px-4 py-2 text-muted">{s.status === 'completed' ? scanSummaryLine(s.summary) : s.status === 'failed' ? 'No result' : 'Not finished'}</td>
                    <td className="num px-4 py-2">{numFmt(s.files_scanned)}</td>
                    <td className="px-4 py-2 font-mono text-xs">{s.created_by}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function ScansPage() {
  const s = useSession();
  const readOnly = !!s.me && !s.can('runScans');
  return (
    <>
      <PageHeader eyebrow="Threat protection" title="Repository scan" subtitle="Check code you are about to use before you run it." />
      <div className="space-y-4">
        <Panel title="What this does" icon={ShieldCheck} id="scan-explainer">
          <p className="text-sm">Checks a repository for malicious packages, scripts that run on install, hidden code and risky build steps. It reads the files; it never runs them.</p>
          <p className="mt-2 text-xs text-subtle">Nothing from the repository is installed, built or executed on this platform. Repositories reached by web address are downloaded through the platform&apos;s controlled internet gateway.</p>
        </Panel>
        {readOnly ? (
          <Panel title="Scan a repository" icon={ScanSearch} id="scan-submit">
            <p className="text-sm text-muted" data-testid="scans-readonly">{denyReason.runScans}</p>
          </Panel>
        ) : <SubmitPanel />}
        <RecentScans />
      </div>
    </>
  );
}
