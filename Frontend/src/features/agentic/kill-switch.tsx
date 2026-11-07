import { OctagonX, Power, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { useSystemHealth } from '@/api/hooks/core';
import { useAgenticMutations } from '@/api/hooks/agentic';
import type { KillSwitchState } from '@/api/types';
import { useSession } from '@/app/session';
import { HoldButton } from '@/components/hold-button';
import { useReauth } from '@/components/reauth';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/overlay';
import { Field, Textarea } from '@/components/ui/form';
import { useToast } from '@/components/ui/feedback';
import { useIntentKey } from '@/lib/domain/intent';

export const MIN_REASON = 10;

export function useKillSwitch(): KillSwitchState {
  return useSystemHealth().data?.kill_switch ?? { engaged: false };
}

export const scopeText = (k: KillSwitchState, tenantName?: string) =>
  k.scope === 'all' ? 'all tenants' : `tenant ${k.tenant_id ?? tenantName ?? ''}`.trim();

/** Stop all runs (platform operators) or this tenant's runs. Hold-to-confirm + typed reason + password re-entry. */
export function EngageDialog({ open, onOpenChange, scope, tenantId, tenantName }: { open: boolean; onOpenChange: (o: boolean) => void; scope: 'all' | 'tenant'; tenantId?: string; tenantName?: string }) {
  const m = useAgenticMutations();
  const { toast, fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const intent = useIntentKey();
  const [reason, setReason] = useState('');
  const ready = reason.trim().length >= MIN_REASON && (scope === 'all' || !!tenantId);

  async function engage() {
    const token = await ensure('Stopping agent runs is disruptive. Confirm your password to continue.');
    if (!token) return;
    try {
      const r = await m.engageKillSwitch.mutateAsync({ scope, tenant_id: scope === 'tenant' ? tenantId : undefined, reason: reason.trim(), reauthToken: token, key: intent.key });
      intent.reset();
      setReason('');
      onOpenChange(false);
      toast({ tone: 'success', title: 'Kill switch engaged', description: `${r.runs_stopped ?? 0} running investigation(s) stopped. New runs are blocked until released.` });
    } catch (e) {
      fromError(e, 'Kill switch failed');
    }
  }
  const label = scope === 'all' ? 'ALL tenants' : `tenant ${tenantName ?? tenantId ?? ''}`;
  return (
    <>
      <Dialog
        open={open}
        onOpenChange={onOpenChange}
        title={`Engage kill switch: ${label}`}
        description="Immediately cancels every running AI investigation in scope and blocks new ones. Alerts, cases, approvals and search keep working."
        footer={<Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>}
      >
        <div className="space-y-4">
          <p role="note" className="rounded-lg border border-sev-critical/40 bg-sev-critical/10 p-3 text-sm">
            <strong className="text-sev-critical">Scope: {label}.</strong> This is recorded in the audit log with your name and the reason below.
          </p>
          <Field label="Reason (required)" hint={`At least ${MIN_REASON} characters. Explain what you observed.`}>
            {(p) => <Textarea {...p} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. Investigation worker attempted egress to a non-allowlisted host" />}
          </Field>
          <div className="flex flex-wrap items-center gap-3">
            <HoldButton variant="danger" durationMs={1800} disabled={!ready} busy={m.engageKillSwitch.isPending} onConfirm={() => void engage()} hint="Press and hold for 1.8 seconds to engage the kill switch. Release early to cancel.">
              <OctagonX className="h-4 w-4" aria-hidden /> Hold to engage
            </HoldButton>
            {!ready && <span className="text-xs text-subtle">Enter a reason to enable the control.</span>}
          </div>
        </div>
      </Dialog>
      {dialog}
    </>
  );
}

export function ReleaseDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const m = useAgenticMutations();
  const { toast, fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const intent = useIntentKey();
  const [reason, setReason] = useState('');
  async function release() {
    const token = await ensure('Releasing the kill switch lets AI investigations run again. Confirm your password.');
    if (!token) return;
    try {
      await m.releaseKillSwitch.mutateAsync({ reason: reason.trim(), reauthToken: token, key: intent.key });
      intent.reset();
      setReason('');
      onOpenChange(false);
      toast({ tone: 'success', title: 'Kill switch released', description: 'AI investigations can run again.' });
    } catch (e) {
      fromError(e, 'Release failed');
    }
  }
  return (
    <>
      <Dialog
        open={open}
        onOpenChange={onOpenChange}
        title="Release kill switch"
        description="Confirm the cause is understood before allowing investigation runs again."
        footer={
          <>
            <Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
            <Button variant="primary" disabled={reason.trim().length < MIN_REASON} loading={m.releaseKillSwitch.isPending} onClick={() => void release()}>
              <ShieldCheck className="h-4 w-4" aria-hidden /> Release
            </Button>
          </>
        }
      >
        <Field label="Reason (required)" hint={`At least ${MIN_REASON} characters. Recorded in the audit log.`}>
          {(p) => <Textarea {...p} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. Egress rule fixed and verified; worker image rebuilt" />}
        </Field>
      </Dialog>
      {dialog}
    </>
  );
}

/** Convenience for pages that need the engaged state + who may release it. */
export function useCanRelease(k: KillSwitchState): boolean {
  const s = useSession();
  if (!k.engaged || !s.can('killSwitch')) return false;
  return k.scope === 'all' ? s.isPlatformOperator : true;
}

export const KillIcon = Power;
