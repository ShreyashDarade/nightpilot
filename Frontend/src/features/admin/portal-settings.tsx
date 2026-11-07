import { Building2, MessageSquare } from 'lucide-react';
import { usePortalSettings, useSavePortalSettings } from '@/api/hooks/admin';
import { Pill } from '@/components/badges';
import { Panel } from '@/components/panel';
import { ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { cn } from '@/lib/ui/cn';
import { READ_ONLY_ADMIN } from '@/lib/auth/permissions';

/** GET/PUT /v1/admin/portal: what this tenant's customer_viewer users can do in /portal. */
export function PortalSettingsPanel({ readOnly = false }: { readOnly?: boolean } = {}) {
  const q = usePortalSettings();
  const save = useSavePortalSettings();
  const { toast, fromError } = useToast();
  const s = q.data;
  async function toggle(v: boolean) {
    try {
      await save.mutateAsync({ comments_enabled: v });
      toast({ tone: 'success', title: v ? 'Portal comments turned on' : 'Portal comments turned off', description: 'Applies to this tenant’s customer users immediately. Audited.' });
    } catch (e) {
      fromError(e, 'Could not change portal settings');
    }
  }
  return (
    <Panel title="Customer portal" icon={Building2}>
      <p className="mb-3 text-xs text-muted">MSSP customers sign in with the Customer (portal) role and see a lean, read-only view of this tenant at <span className="font-mono">/portal</span>. Raw evidence, AI settings, hunting and administration are never shown there.</p>
      {q.isLoading ? <LoadingRows rows={2} /> : q.isError || !s ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : (
        <div className="space-y-3">
          <div className="flex items-start justify-between gap-4 rounded-lg border border-line/20 p-3">
            <div>
              <p id="portal-comments-label" className="flex items-center gap-1.5 text-sm font-medium"><MessageSquare className="h-4 w-4 text-cyan-text" aria-hidden /> Customers may comment on their cases</p>
              <p className="mt-0.5 text-xs text-muted">Comments go on the case timeline and your SOC team is notified. Customers still cannot change status, severity or anything else.</p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={s.comments_enabled}
              aria-labelledby="portal-comments-label"
              disabled={save.isPending || readOnly}
              title={readOnly ? READ_ONLY_ADMIN : undefined}
              onClick={() => void toggle(!s.comments_enabled)}
              className={cn('relative mt-0.5 inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors disabled:opacity-50', s.comments_enabled ? 'border-cyan bg-cyan' : 'border-line/40 bg-fg/10')}
            >
              <span className={cn('inline-block h-4 w-4 rounded-full bg-white shadow transition-transform', s.comments_enabled ? 'translate-x-6' : 'translate-x-1')} />
            </button>
          </div>
          {readOnly && <p role="note" className="text-xs text-muted">{READ_ONLY_ADMIN}</p>}
          {s.can_see && <p className="flex flex-wrap items-center gap-1.5 text-xs text-subtle">Customers can see: {s.can_see.map((c) => <Pill key={c}>{c}</Pill>)}</p>}
        </div>
      )}
    </Panel>
  );
}
