import { Link, useParams } from '@tanstack/react-router';
import { ArrowLeft, Braces, CalendarClock, FileBarChart, FileCode2, FileDown, FileSpreadsheet, Loader2, ShieldCheck, Sparkles, TriangleAlert } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useSystemHealth } from '@/api/hooks/core';
import { exportReport, useReport, type ExportFormat } from '@/api/hooks/hunting-intel-reports';
import { ModelChip } from '@/components/model-chip';
import { providerLabel, reasonText } from '@/lib/domain/ai-format';
import type { AIProviderId, Report, VerifierReport } from '@/api/types';
import { useSession } from '@/app/session';
import { AIBadge, Pill } from '@/components/badges';
import { PageHeader, Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { BusyIndicator, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Tooltip } from '@/components/ui/overlay';
import { pct, utc } from '@/lib/ui/format';
import { actorLabel } from '@/lib/domain/people';
import { denyReason } from '@/lib/auth/permissions';
import { usePortalMode } from '@/lib/auth/portal-mode';
import { CitedValues, Narrative, ReportStatusPill, SectionBody, reportTypeLabel } from './report-parts';

function VerifierBadge({ v }: { v?: VerifierReport | null }) {
  if (!v) return <Pill tone="warn" icon={TriangleAlert}>Not verified</Pill>;
  return v.passed ? (
    <Pill tone="ok" icon={ShieldCheck} title="The API re-verified every citation in this summary.">Verified · citations {pct(v.citation_validity)} · coverage {pct(v.claim_support_coverage)}</Pill>
  ) : (
    <Pill tone="danger" icon={TriangleAlert}>Unverified</Pill>
  );
}

function UnverifiedBanner({ v }: { v: VerifierReport }) {
  return (
    <div role="alert" className="mb-3 rounded-lg border-2 border-sev-critical/60 bg-sev-critical/10 p-3 text-sm">
      <p className="flex items-center gap-2 font-semibold text-sev-critical"><TriangleAlert className="h-4 w-4" aria-hidden /> Unverified summary: do not rely on it without checking the cited values.</p>
      <p className="mt-1 text-muted">The verifier did not pass this generated text (citation validity {pct(v.citation_validity)}, claim coverage {pct(v.claim_support_coverage)}).</p>
      <ul className="mt-1.5 space-y-0.5 text-xs text-muted">
        {v.invalid_evidence_ids.length > 0 && <li>Invalid citations: <span className="font-mono">{v.invalid_evidence_ids.join(', ')}</span></li>}
        {v.unsupported_claims.length > 0 && <li>Unsupported statements: {v.unsupported_claims.map((i) => `#${i + 1}`).join(', ')}</li>}
        {v.policy_violations.length > 0 && <li>Policy: {v.policy_violations.join('; ')}</li>}
        {v.injection_flags.length > 0 && <li>Possible prompt injection in: <span className="font-mono">{v.injection_flags.join(', ')}</span></li>}
      </ul>
    </div>
  );
}

/** Narration model: the report's own `ai_selection`; only when that's absent, the tenant's current setting (labelled as such). */
export function NarrationChip({ r }: { r: Report }) {
  const sel = r.ai_selection ?? null;
  const health = useSystemHealth();
  if (!r.params.include_ai_summary && !r.ai_summary) return <span className="text-subtle">No AI summary</span>;
  const cur = sel ? null : health.data?.model_gateway.purposes?.report_narration;
  const provider = String(sel?.provider ?? cur?.provider ?? health.data?.model_gateway.provider ?? 'deterministic');
  const model = sel ? sel.model : cur?.model;
  const name = providerLabel[provider as AIProviderId] ?? provider;
  const label = provider === 'deterministic' ? 'Deterministic' : model ? `${name} · ${model}` : name;
  const fellBack = !!sel?.requested_provider && sel.requested_provider !== 'deterministic' && sel.requested_provider !== sel.provider && /:/.test(sel.reason ?? '');
  const note = sel
    ? [sel.requested_provider && sel.requested_provider !== sel.provider ? `Requested ${providerLabel[sel.requested_provider as AIProviderId] ?? sel.requested_provider}` : null, sel.settings_version != null ? `AI settings version ${sel.settings_version}` : null, 'Recorded on this report'].filter(Boolean).join(' · ')
    : "This report doesn't record its narration model; showing the tenant's current setting";
  return <ModelChip label={label} provider={provider} degraded={fellBack} reason={reasonText(sel ? sel.reason : cur?.reason)} note={note} />;
}

function Generating({ r }: { r: Report }) {
  const [, tick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, []);
  const elapsed = Math.max(0, Math.round((Date.now() - +new Date(r.created_at)) / 1000));
  return (
    <Panel title="Generating report" icon={Loader2}>
      <div role="status" aria-live="polite">
        <p className="flex items-center gap-2 text-sm"><Loader2 className="h-4 w-4 animate-spin text-cyan-text" aria-hidden /> Building sections off the request path{r.params.include_ai_summary ? ', then writing and verifying the AI summary' : ''}… <span className="num text-subtle">{elapsed}s</span></p>
        <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-fg/10" aria-hidden>
          <div className="h-full w-1/3 animate-[shimmer_1.4s_ease-in-out_infinite] rounded-full bg-cyan" style={{ transform: 'translateX(-100%)' }} />
        </div>
        <p className="mt-2 text-xs text-subtle">This page checks for completion every second. You can leave; the report keeps generating.</p>
      </div>
    </Panel>
  );
}

export function ReportViewerPage() {
  const { reportId } = useParams({ strict: false }) as { reportId: string };
  const s = useSession();
  const q = useReport(reportId);
  const { toast, fromError } = useToast();
  const [busy, setBusy] = useState<ExportFormat | null>(null);
  const canExport = s.can('exportReport');
  const portal = usePortalMode();

  async function doExport(f: ExportFormat) {
    // Open the tab synchronously so the browser doesn't treat it as a popup; fill it once the file arrives.
    const w = f === 'html' ? window.open('about:blank', '_blank') : null;
    if (w) w.opener = null;
    setBusy(f);
    try {
      await exportReport(reportId, f, w);
      if (f !== 'html') toast({ tone: 'success', title: `Exported ${f.toUpperCase()}`, description: 'The export is recorded in the audit log.' });
    } catch (e) {
      w?.close();
      fromError(e, 'Export failed');
    } finally {
      setBusy(null);
    }
  }

  const back = portal ? (
    <Link to="/portal/reports" className="inline-flex items-center gap-1 text-sm text-cyan-text hover:underline"><ArrowLeft className="h-3.5 w-3.5" aria-hidden /> All reports</Link>
  ) : <Link to="/reports" search={{ tab: 'reports' } as never} className="inline-flex items-center gap-1 text-sm text-cyan-text hover:underline"><ArrowLeft className="h-3.5 w-3.5" aria-hidden /> All reports</Link>;
  if (q.isLoading) return <><PageHeader eyebrow="Reports" title="Report" actions={back} /><LoadingRows rows={8} /></>;
  if (!q.data) return <><PageHeader eyebrow="Reports" title="Report" actions={back} /><div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div></>;
  const r = q.data;
  const summary = r.ai_summary?.trim() ?? '';
  // The generated summary is often also stored as a narrative section; show it once.
  // In the customer portal, evidence sections (raw record listings) are not shown.
  const sections = r.sections.filter((x) => !(summary && x.kind === 'narrative' && x.body.trim() === summary) && !(portal && x.kind === 'evidence'));
  const generatedTexts = [summary, ...sections.filter((x) => x.provenance === 'generated').map((x) => x.body)].filter(Boolean);
  const exportBtn = (f: ExportFormat, icon: typeof Braces, label: string) => {
    const Icon = icon;
    return (
      <Tooltip content={!canExport ? denyReason.exportReport : f === 'html' ? 'Opens the print-ready page in a new tab (Save as PDF from the browser)' : `Download ${label}`}>
        <span><Button size="sm" onClick={() => void doExport(f)} loading={busy === f} disabled={!canExport || r.status !== 'ready'}><Icon className="h-3.5 w-3.5" aria-hidden /> {label}</Button></span>
      </Tooltip>
    );
  };

  return (
    <>
      <PageHeader
        eyebrow={`Reports · ${reportTypeLabel[r.type]}`}
        title={r.title}
        subtitle={<>Window {utc(r.params.window_from)} → {utc(r.params.window_to)} · displayed in <span className="font-mono">{r.params.timezone}</span></>}
        actions={portal ? <>{back}{exportBtn('pdf', FileDown, 'PDF')}</> : <>{back}{exportBtn('pdf', FileDown, 'PDF')}{exportBtn('json', Braces, 'JSON')}{exportBtn('csv', FileSpreadsheet, 'CSV')}{exportBtn('html', FileCode2, 'HTML / print')}</>}
      />
      <BusyIndicator queries={q} className="-mt-3 mb-3 empty:hidden" />
      <div className="glass mb-4 grid gap-3 p-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <Stat label="Status"><ReportStatusPill status={r.status} /></Stat>
        <Stat label="Created">{actorLabel(r.created_by, s.userId)} · <Time iso={r.created_at} /></Stat>
        <Stat label="Source">{r.schedule_id ? <span className="inline-flex items-center gap-1"><CalendarClock className="h-3.5 w-3.5" aria-hidden /> Schedule <span className="font-mono text-xs">{r.schedule_id}</span></span> : 'On demand'}</Stat>
        <Stat label="Narrated by"><NarrationChip r={r} /></Stat>
        <Stat label="Report id"><span className="font-mono text-xs">{r.id}</span></Stat>
        <Stat label="Content hash (sha256)">{r.content_hash ? <span className="block truncate font-mono text-xs" title={r.content_hash}>{r.content_hash}</span> : <span className="text-subtle">Set when ready</span>}</Stat>
      </div>

      {r.status === 'generating' ? (
        <Generating r={r} />
      ) : r.status === 'failed' ? (
        <div className="glass p-5" role="alert">
          <p className="flex items-center gap-2 font-medium text-sev-critical"><TriangleAlert className="h-4 w-4" aria-hidden /> Report generation failed</p>
          <p className="mt-1 text-sm text-muted">{r.error ?? 'No error detail was recorded.'}</p>
        </div>
      ) : (
        <div className="space-y-4">
          {summary && (
            <Panel title="AI summary" icon={Sparkles} ai id="ai-summary" actions={<VerifierBadge v={r.ai_summary_verifier} />}>
              {r.ai_summary_verifier && !r.ai_summary_verifier.passed && <UnverifiedBanner v={r.ai_summary_verifier} />}
              {!r.ai_summary_verifier && <p role="note" className="mb-3 text-sm text-warn">No verifier result was recorded for this summary: treat it as unverified.</p>}
              <Narrative report={r} body={summary} />
              <CitedValues report={r} texts={generatedTexts} />
            </Panel>
          )}
          {!summary && r.params.include_ai_summary === false && <p className="text-xs text-subtle">Generated without an AI summary.</p>}
          {sections.map((x, i) => (
            <Panel
              key={`${i}-${x.title}`}
              id={`sec-${i}`}
              ai={x.provenance === 'generated'}
              icon={x.provenance === 'generated' ? Sparkles : FileBarChart}
              title={x.title}
              actions={x.provenance === 'generated' ? (x.data.verified === true ? <Pill tone="ok" icon={ShieldCheck}>Verified</Pill> : x.data.verified === false ? <Pill tone="danger" icon={TriangleAlert}>Unverified</Pill> : undefined) : <Pill tone="cyan">{x.kind}</Pill>}
            >
              <SectionBody report={r} s={x} />
              {x.provenance === 'generated' && !summary && <CitedValues report={r} texts={[x.body]} />}
            </Panel>
          ))}
          {sections.length === 0 && !summary && <div className="glass p-6 text-sm text-muted">This report has no sections.</div>}
          <p className="flex items-center gap-1.5 text-xs text-subtle"><AIBadge /> marks generated text. Everything else in this report is observed data from this tenant only.</p>
        </div>
      )}
    </>
  );
}
