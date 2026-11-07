import { AlertTriangle, CheckCircle2, Clock, XCircle } from 'lucide-react';
import type { AuditSinkVerify } from '@/api/types';
import { cn } from '@/lib/ui/cn';

export const CHAINER_STALLED_TEXT = 'Audit chaining stalled: newest events are not yet covered by the tamper-evident chain.';

/** Outcome of POST /v1/admin/audit-sink/verify. Success is shown only when ok is true; a stalled chainer is a prominent warning, never a green tick. */
export function ChainVerifyResult({ verify }: { verify: AuditSinkVerify }) {
  const stalled = verify.reason === 'chainer_stalled';
  const unchained = verify.unchained_events ?? 0;
  const age = verify.oldest_unchained_age_s;
  const tail = unchained > 0 && (
    <span className="block text-xs" data-testid="verify-unchained">
      <Clock className="mr-1 inline h-3 w-3" aria-hidden />
      {unchained.toLocaleString()} event{unchained === 1 ? '' : 's'} not yet chained{age ? `, oldest ${Math.round(age)} s` : ''}. {stalled ? 'They are not covered by this check.' : 'They are not covered by this check yet and are linked within a few seconds.'}
    </span>
  );
  const detail = verify.checked_events != null && (
    <span className="block text-xs text-subtle">
      {verify.checked_events.toLocaleString()} events checked{verify.chained_through_pos ? ` (chain positions 1 to ${verify.chained_through_pos.toLocaleString()})` : ''}{verify.sink_checked === false ? ' · in-app chain only (the sink copy could not be read back)' : verify.sink_checked ? ' · sink copy compared' : ''}{verify.reason && !stalled ? ` · ${verify.reason}` : ''}
    </span>
  );
  if (stalled) {
    return (
      <div role="alert" className="mt-2 rounded-md border border-warn/50 bg-warn/10 p-2.5 text-sm text-warn" data-testid="verify-stalled">
        <p className="flex items-start gap-1.5 font-semibold"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />{CHAINER_STALLED_TEXT}</p>
        {tail}
        {detail}
      </div>
    );
  }
  if (!verify.ok) {
    return (
      <div role="status" className={cn('mt-2 text-sm text-sev-critical')} data-testid="verify-failed">
        <p className="flex items-start gap-1.5"><XCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />{verify.broken_at ? <span>Chain broken at <span className="font-mono">{verify.broken_at}</span>. Treat records after it as untrusted.</span> : <span>Verification did not pass{verify.reason ? ` (${verify.reason})` : ''}.</span>}</p>
        {tail && <span className="text-warn">{tail}</span>}
        {detail}
      </div>
    );
  }
  return (
    <div role="status" className="mt-2 text-sm text-ok" data-testid="verify-ok">
      <p className="flex items-start gap-1.5"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /><span>Chain intact through <span className="font-mono">{verify.verified_through ?? '—'}</span>.</span></p>
      {tail && <span className="text-warn">{tail}</span>}
      {detail}
    </div>
  );
}
