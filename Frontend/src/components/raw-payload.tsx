import { Copy, FileWarning, Loader2 } from 'lucide-react';
import { useState } from 'react';
import { ApiError } from '@/api/client';
import { useEvidenceRaw } from '@/api/hooks/admin';
import { useSession } from '@/app/session';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { ErrorState } from '@/components/ui/feedback';
import { denyReason } from '@/lib/auth/permissions';
import { usePortalMode } from '@/lib/auth/portal-mode';

/**
 * "View raw payload" (FR-004): the original event as received, fetched on request (the read is audited).
 * Untrusted content: always shown as escaped monospace text in a <pre>, never parsed or rendered as HTML.
 */
export function RawPayloadButton({ evidenceId }: { evidenceId: string }) {
  const s = useSession();
  const portal = usePortalMode();
  const [open, setOpen] = useState(false);
  // evidence:read_raw is L2+: l1, auditor and the customer portal never get the control
  if (portal || !s.can('readRawEvidence')) return null;
  return (
    <div className="mt-2">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="inline-flex items-center gap-1 text-xs text-subtle hover:text-fg">
        <FileWarning className="h-3 w-3" aria-hidden /> {open ? 'Hide raw payload' : 'View raw payload'}
      </button>
      {open && <RawPayloadView evidenceId={evidenceId} />}
    </div>
  );
}

export function RawPayloadView({ evidenceId }: { evidenceId: string }) {
  const q = useEvidenceRaw(evidenceId);
  const [copied, setCopied] = useState(false);
  if (q.isLoading) return <p className="mt-2 flex items-center gap-1.5 text-xs text-subtle"><Loader2 className="h-3 w-3 animate-spin" aria-hidden /> Loading raw payload…</p>;
  if (q.error instanceof ApiError && q.error.status === 403) return <p role="note" className="mt-2 text-xs text-warn">{q.error.message || denyReason.readRawEvidence} Raw payloads are not available for your role.</p>;
  if (q.isError || !q.data) return <div className="mt-2"><ErrorState error={q.error} compact /></div>;
  const r = q.data;
  const text = typeof r.payload === 'string' ? r.payload : JSON.stringify(r.payload, null, 2);
  return (
    <section aria-label="Raw payload (untrusted content)" className="mt-2 rounded-lg border border-dashed border-warn/50 bg-warn/[0.05] p-2">
      <div className="mb-1.5 flex flex-wrap items-center gap-2 text-[11px]">
        <span className="rounded bg-warn/15 px-1.5 py-0.5 font-semibold uppercase tracking-wide text-warn">Untrusted content</span>
        <span className="text-subtle">shown as text only; it was treated as data, never as instructions</span>
        <Button size="xs" variant="ghost" className="ml-auto" onClick={() => void navigator.clipboard?.writeText(text).then(() => setCopied(true))}><Copy className="h-3 w-3" aria-hidden /> {copied ? 'Copied' : 'Copy'}</Button>
      </div>
      <dl className="mb-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[11px] text-subtle">
        <dt>sha256</dt><dd className="break-all text-muted" data-testid="raw-sha256">{r.payload_sha256}</dd>
        <dt>received</dt><dd className="text-muted"><Time iso={r.received_at} /> · {r.source}</dd>
        <dt>retention</dt><dd className="text-muted">{r.retention_class}{r.parser_version ? ` · parser ${r.parser_version}` : ''}</dd>
      </dl>
      <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-void/60 p-2 font-mono text-[11px] text-fg" data-testid="raw-payload">{text}</pre>
    </section>
  );
}
