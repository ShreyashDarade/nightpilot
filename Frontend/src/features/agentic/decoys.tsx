import { Link } from '@tanstack/react-router';
import { Archive, Crosshair, KeyRound, FileText, Plus, ShieldAlert, Sigma, type LucideIcon } from 'lucide-react';
import { useState } from 'react';
import { useAgenticMutations, useDecoys } from '@/api/hooks/agentic';
import type { Decoy, DecoyKind, DecoyStatus } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill, type Tone } from '@/components/badges';
import { PageHeader } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { useIntentKey } from '@/lib/domain/intent';
import { denyReason } from '@/lib/auth/permissions';

const kindMeta: Record<DecoyKind, { label: string; icon: LucideIcon }> = {
  credential: { label: 'Credential', icon: KeyRound },
  api_key: { label: 'API key', icon: Sigma },
  file: { label: 'File', icon: FileText },
  answer_key: { label: 'Answer key', icon: Crosshair },
};
const statusMeta: Record<DecoyStatus, { label: string; tone: Tone }> = {
  armed: { label: 'Armed', tone: 'ok' },
  tripped: { label: 'Tripped', tone: 'danger' },
  retired: { label: 'Retired', tone: 'neutral' },
};

function CreateDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const m = useAgenticMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [kind, setKind] = useState<DecoyKind>('credential');
  const [name, setName] = useState('');
  const [placement, setPlacement] = useState('');
  async function save() {
    try {
      await m.createDecoy.mutateAsync({ kind, name, placement, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'Decoy armed', description: 'Any use of it raises a Critical, high-confidence alert.' });
      setName('');
      setPlacement('');
      onOpenChange(false);
    } catch (e) {
      fromError(e, 'Could not plant decoy');
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Plant a decoy" description="Decoys have no legitimate use. Any touch is treated as a top-severity event." footer={<><Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.createDecoy.isPending} disabled={!name.trim() || !placement.trim()}>Arm decoy</Button></>}>
      <div className="space-y-4">
        <Field label="Kind">{(p) => <Select {...p} value={kind} onChange={(e) => setKind(e.target.value as DecoyKind)}>{(Object.keys(kindMeta) as DecoyKind[]).map((k) => <option key={k} value={k}>{kindMeta[k].label}</option>)}</Select>}</Field>
        <Field label="Name">{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} placeholder="svc-backup-admin (decoy)" />}</Field>
        <Field label="Placement" hint="Where it is planted, so an analyst can see what was reached.">{(p) => <Input {...p} value={placement} onChange={(e) => setPlacement(e.target.value)} placeholder="Vault path kv/ci/legacy" />}</Field>
      </div>
    </Dialog>
  );
}

function DecoyCard({ d }: { d: Decoy }) {
  const s = useSession();
  const m = useAgenticMutations();
  const { fromError } = useToast();
  const K = kindMeta[d.kind];
  const st = statusMeta[d.status];
  const tripped = d.status === 'tripped';
  const can = s.can('manageDecoys');
  async function retire() {
    try {
      await m.retireDecoy.mutateAsync({ id: d.id });
    } catch (e) {
      fromError(e, 'Could not retire decoy');
    }
  }
  return (
    <li className={cn('glass min-w-0 p-4', tripped && 'border-2 border-sev-critical shadow-[0_0_30px_-10px_rgb(var(--sev-critical))]', d.status === 'retired' && 'border-dashed bg-transparent')}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex flex-wrap items-center gap-2">
            <K.icon className="h-4 w-4 text-cyan-text" aria-hidden />
            <span className="font-medium [overflow-wrap:anywhere]">{d.name}</span>
            <Pill>{K.label}</Pill>
          </p>
          <p className="mt-1 text-xs text-subtle [overflow-wrap:anywhere]">Placed at <span className="font-mono">{d.placement}</span> · <span className="font-mono">{d.id}</span></p>
        </div>
        <Pill tone={st.tone} icon={tripped ? ShieldAlert : undefined}>{st.label}</Pill>
      </div>
      {tripped && (
        <div role="alert" className="mt-3 rounded-lg border border-sev-critical/50 bg-sev-critical/10 p-3 text-sm">
          <p className="font-semibold text-sev-critical">Top-severity event: a decoy was used.</p>
          <p className="mt-0.5">Touched by <span className="font-mono [overflow-wrap:anywhere]">{d.tripped_by}</span> <Time iso={d.tripped_at} />. No legitimate workflow reads this, so confidence is high.</p>
          {d.alert_id && <Link to="/alerts/$alertId" params={{ alertId: d.alert_id }} className="mt-1 inline-block font-medium text-cyan-text underline">Open linked alert {d.alert_id}</Link>}
        </div>
      )}
      {d.status !== 'retired' && (
        <div className="mt-3">
          <Tooltip content={tripped ? 'A tripped decoy is evidence and cannot be retired while its incident is open.' : can ? 'Stop monitoring this decoy' : denyReason.manageDecoys}>
            <span><Button size="xs" variant="outline" disabled={!can || tripped} loading={m.retireDecoy.isPending} onClick={() => void retire()}><Archive className="h-3 w-3" aria-hidden /> Retire</Button></span>
          </Tooltip>
        </div>
      )}
    </li>
  );
}

export function DecoysPage() {
  const q = useDecoys();
  const s = useSession();
  const [add, setAdd] = useState(false);
  const order: Record<DecoyStatus, number> = { tripped: 0, armed: 1, retired: 2 };
  const list = [...(q.data ?? [])].sort((a, b) => order[a.status] - order[b.status]);
  const counts = { armed: list.filter((d) => d.status === 'armed').length, tripped: list.filter((d) => d.status === 'tripped').length };
  return (
    <>
      <PageHeader eyebrow="Tripwires" title="Decoys" subtitle={`${counts.armed} armed · ${counts.tripped} tripped. Planted credentials, API keys, files and an answer key that nothing legitimate should touch.`}
        actions={<Tooltip content={s.can('manageDecoys') ? 'Plant a new decoy' : denyReason.manageDecoys}><span><Button variant="primary" onClick={() => setAdd(true)} disabled={!s.can('manageDecoys')}><Plus className="h-4 w-4" aria-hidden /> Plant decoy</Button></span></Tooltip>} />
      {q.isLoading ? <LoadingRows rows={4} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : list.length === 0 ? <div className="glass"><EmptyState icon={Crosshair} title="No decoys planted">Plant a decoy credential or file so any attacker or rogue agent that touches it is caught immediately.</EmptyState></div> : (
        <ul className="grid gap-3 lg:grid-cols-2">{list.map((d) => <DecoyCard key={d.id} d={d} />)}</ul>
      )}
      {add && <CreateDialog open={add} onOpenChange={setAdd} />}
    </>
  );
}
