import { Link, useParams } from '@tanstack/react-router';
import { ArrowLeft, CheckCircle2, CircleDashed, FileCode2, ListFilter, Loader2, OctagonAlert, ScanSearch, ShieldQuestion } from 'lucide-react';
import { useState } from 'react';
import { useScan } from '@/api/hooks/detectors';
import { Pill, type Tone } from '@/components/badges';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { Select } from '@/components/ui/form';
import { SEVERITIES, groupScanFindings, isScanActive, scanKindText, scanStage, scanStatusMeta, severityLabel, type Scan, type ScanFinding, type Severity } from '@/lib/domain/detectors';

const numFmt = (n: number) => n.toLocaleString('en-US');
const sevTone = (s: string): Tone => (s === 'critical' || s === 'high' ? 'danger' : s === 'medium' ? 'warn' : s === 'low' ? 'cyan' : 'neutral');

const STEPS = ['Fetching', 'Scanning', 'Done'] as const;

/** Which of the three steps is current. Only the stage the API reports is shown: there is no percentage. */
function Progress({ scan }: { scan: Scan }) {
  const meta = scanStatusMeta(scan.status);
  const { step } = scanStage(scan.status);
  return (
    <Panel title="Progress" icon={Loader2} id="scan-progress">
      <p role="status" aria-live="polite" className="mb-3 text-sm" data-testid="scan-progress-text">{meta.label}. This page updates by itself; you can leave it and come back.</p>
      <ol className="flex flex-wrap gap-3" aria-label="Scan steps">
        {STEPS.map((label, i) => {
          const n = i + 1;
          const state = n < step ? 'done' : n === step ? 'current' : 'todo';
          const Icon = state === 'done' ? CheckCircle2 : state === 'current' ? Loader2 : CircleDashed;
          return (
            <li key={label} aria-current={state === 'current' ? 'step' : undefined} className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-sm ${state === 'current' ? 'border-cyan/40 bg-cyan/10' : 'border-line/20'}`}>
              <Icon className={`h-4 w-4 ${state === 'current' ? 'animate-spin text-cyan-text motion-reduce:animate-none' : state === 'done' ? 'text-ok' : 'text-subtle'}`} aria-hidden />
              <span className={state === 'todo' ? 'text-subtle' : 'font-medium'}>{n}. {label}</span>
              <span className="text-xs text-subtle">{state === 'done' ? '(finished)' : state === 'current' ? '(now)' : '(waiting)'}</span>
            </li>
          );
        })}
      </ol>
    </Panel>
  );
}

function Failed({ scan }: { scan: Scan }) {
  return (
    <div role="alert" className="glass flex items-start gap-3 border-danger/40 p-4" data-testid="scan-failed">
      <OctagonAlert className="mt-0.5 h-5 w-5 shrink-0 text-danger" aria-hidden />
      <div className="text-sm">
        <p className="font-semibold">The scan could not finish.</p>
        <p className="mt-1 text-muted [overflow-wrap:anywhere]">{scan.error ?? 'The API gave no reason.'}</p>
        <p className="mt-2 text-xs text-subtle">Nothing was found or cleared. Check the address or file and start a new scan.</p>
      </div>
    </div>
  );
}

export function FindingItem({ f }: { f: ScanFinding }) {
  return (
    <li className="space-y-2 rounded-lg border border-line/20 bg-void/30 p-3" data-testid="scan-finding" data-severity={f.severity}>
      <div className="flex flex-wrap items-center gap-2">
        <Pill tone={sevTone(f.severity)}>{severityLabel(f.severity)}</Pill>
        <span className="text-sm font-medium">{scanKindText(f.kind, f.severity)}</span>
        {f.line != null && <span className="text-xs text-subtle">line {f.line}</span>}
        <span className="ml-auto break-all font-mono text-[11px] text-subtle" title="The rule that matched">{f.rule_id}</span>
      </div>
      {f.snippet?.trim() ? <pre tabIndex={0} role="region" aria-label={`Code from ${f.file}${f.line != null ? ` line ${f.line}` : ''}`} className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line/20 bg-void/60 p-3 font-mono text-xs text-fg">{f.snippet}</pre> : null}
      <p className="text-sm text-muted [overflow-wrap:anywhere]">{f.explanation}</p>
      {f.package && (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-sm sm:grid-cols-4">
          <div><dt className="label-caps">Ecosystem</dt><dd className="font-mono text-xs">{f.package.ecosystem}</dd></div>
          <div><dt className="label-caps">Package</dt><dd className="break-all font-mono text-xs">{f.package.name}</dd></div>
          <div><dt className="label-caps">Version</dt><dd className="font-mono text-xs">{f.package.version ?? 'Any version'}</dd></div>
          <div><dt className="label-caps">Advisory</dt><dd className="break-all font-mono text-xs">{f.package.advisory_id}</dd></div>
        </dl>
      )}
    </li>
  );
}

function Results({ scan }: { scan: Scan }) {
  const [sev, setSev] = useState<Severity | ''>('');
  const all = scan.findings ?? [];
  const shown = sev ? all.filter((f) => f.severity === sev) : all;
  const groups = groupScanFindings(shown);

  const counted = SEVERITIES.reduce((n, s) => n + (scan.summary[s] ?? 0), 0);
  if (scan.findings == null && counted > 0) {
    // the summary says something was found but the list did not come with it: never show that as a clean scan
    return (
      <Panel title="Results" icon={FileCode2} id="scan-results">
        <p role="alert" className="text-sm text-warn" data-testid="scan-findings-missing">The scan reports {counted} finding{counted === 1 ? '' : 's'}, but the list was not returned. Reload the page; if it stays like this, the details are not available.</p>
      </Panel>
    );
  }
  if (all.length === 0 && scan.files_scanned === 0) {
    return (
      <Panel title="Results" icon={ShieldQuestion} id="scan-results">
        <p role="status" className="text-sm text-warn" data-testid="scan-no-files">The scan read no files, so nothing was checked. Check that the address or archive holds a repository.</p>
      </Panel>
    );
  }
  if (all.length === 0) {
    return (
      <Panel title="Results" icon={CheckCircle2} id="scan-results">
        <p className="text-sm" data-testid="scan-no-findings">No findings. The scan read {numFmt(scan.files_scanned)} {scan.files_scanned === 1 ? 'file' : 'files'} and found nothing matching its rules.</p>
        <p className="mt-2 flex items-start gap-2 text-xs text-subtle"><ShieldQuestion className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> A clean scan does not prove a repository is safe.</p>
      </Panel>
    );
  }
  return (
    <Panel title={`Results (${shown.length}${sev ? ` of ${all.length}` : ''})`} icon={FileCode2} id="scan-results"
      actions={
        <label className="flex items-center gap-2 text-xs text-muted">
          <ListFilter className="h-3.5 w-3.5" aria-hidden />
          Show
          <Select value={sev} onChange={(e) => setSev(e.target.value as Severity | '')} className="h-8 w-44 py-1 text-xs" aria-label="Severity filter">
            <option value="">All severities</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{severityLabel(s)}</option>)}
          </Select>
        </label>
      }>
      {groups.length === 0 ? <p className="text-sm text-muted">No findings at this severity. Choose &ldquo;All severities&rdquo; to see the rest.</p> : (
        <div className="space-y-5">
          {groups.map((g) => (
            <section key={g.file} aria-label={`Findings in ${g.file}`} data-file={g.file}>
              <h3 className="mb-2 flex flex-wrap items-center gap-2">
                <span className="break-all font-mono text-sm font-medium">{g.file}</span>
                <Pill tone={sevTone(g.worst)}>Worst: {severityLabel(g.worst)}</Pill>
                <span className="text-xs text-subtle">{g.items.length} {g.items.length === 1 ? 'finding' : 'findings'}</span>
              </h3>
              <ul className="space-y-3" aria-label={`Findings in ${g.file}`}>
                {g.items.map((f, i) => <FindingItem key={`${f.rule_id}:${f.line ?? ''}:${i}`} f={f} />)}
              </ul>
            </section>
          ))}
        </div>
      )}
    </Panel>
  );
}

function Summary({ scan }: { scan: Scan }) {
  return (
    <Panel title="Summary" icon={ScanSearch} id="scan-summary">
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Files scanned"><span className="num text-lg font-semibold" data-testid="scan-files-scanned">{numFmt(scan.files_scanned)}</span></Stat>
        {SEVERITIES.map((s) => (
          <Stat key={s} label={severityLabel(s)}><span className="num text-lg font-semibold" data-testid={`scan-count-${s}`}>{numFmt(scan.summary[s] ?? 0)}</span></Stat>
        ))}
        {scan.source.commit && <Stat label="Commit"><span className="break-all font-mono text-xs" title={scan.source.commit}>{scan.source.commit}</span></Stat>}
        {scan.malicious_packages_db_version && <Stat label="Known-malicious package list version"><span className="font-mono text-xs">{scan.malicious_packages_db_version}</span></Stat>}
      </dl>
    </Panel>
  );
}

export function ScanDetailPage() {
  const { scanId } = useParams({ strict: false }) as { scanId?: string };
  const q = useScan(scanId ?? '');
  const scan = q.data;
  const meta = scan ? scanStatusMeta(scan.status) : null;
  const back = <Link to="/protection/scans" className="inline-flex items-center gap-1 text-sm font-medium text-cyan-text hover:underline"><ArrowLeft className="h-4 w-4" aria-hidden /> Back to scans</Link>;

  return (
    <>
      <PageHeader eyebrow="Repository scan" title={scan ? scan.source.value : 'Repository scan'}
        subtitle={scan ? <>{scan.source.kind === 'git' ? 'Git address' : 'Uploaded archive'} · started <Time iso={scan.created_at} /> by <span className="font-mono text-xs">{scan.created_by}</span></> : undefined}
        actions={<>{meta && scan && <span data-testid="scan-status"><Pill tone={meta.tone} icon={isScanActive(scan.status) ? Loader2 : scan.status === 'completed' ? CheckCircle2 : OctagonAlert}>{meta.label}</Pill></span>}{back}</>} />
      {!scanId ? <div className="glass"><EmptyState icon={ScanSearch} title="No scan chosen" action={back}>Open a scan from the list.</EmptyState></div>
        : q.isLoading ? <LoadingRows rows={5} />
        : q.isError || !scan ? <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div>
        : (
          <div className="space-y-4">
            <p className="text-xs text-subtle">This scan only reads the repository&apos;s files. It never runs any of its code.</p>
            {isScanActive(scan.status) && <Progress scan={scan} />}
            {scan.status === 'failed' && <Failed scan={scan} />}
            {scan.status === 'completed' && (
              <>
                <Summary scan={scan} />
                <Results scan={scan} />
              </>
            )}
          </div>
        )}
    </>
  );
}
