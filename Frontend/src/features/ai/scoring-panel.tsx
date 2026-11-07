import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Scale } from 'lucide-react';
import { ApiError, http } from '@/api/client';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { LoadingRows, useToast } from '@/components/ui/feedback';
import { actorLabel } from '@/lib/domain/people';
import { READ_ONLY_ADMIN } from '@/lib/auth/permissions';
import { Switch } from './ai-models-page';

/** GET/PUT /v1/admin/scoring: the default scoring policy and opt-in rule packs (admin). */
export interface RulePack {
  id: string;
  /** "candidate" until validated on held-out data */
  status: string;
  why: string;
  rules: string[];
  enabled: boolean;
}
export interface ScoringSettings {
  policy_version: string | null;
  effective_policy_version: string | null;
  rule_packs: string[];
  available: RulePack[];
  updated_by?: string | null;
  updated_at?: string | null;
  note?: string;
}

const KEY = ['admin-scoring'] as const;
const packStatus = (s: string) => (s === 'validated' ? { tone: 'ok' as const, label: 'validated' } : { tone: 'warn' as const, label: 'not yet validated on held-out data' });

export function ScoringPanel({ readOnly = false }: { readOnly?: boolean } = {}) {
  const s = useSession();
  const qc = useQueryClient();
  const { toast, fromError } = useToast();
  const admin = s.can('viewAdminSettings'); // admin:settings:read (admin, auditor); editing is admin:settings (admin only)
  const ro = readOnly || !s.can('manageUsers');
  const q = useQuery({
    queryKey: KEY,
    queryFn: async () => (await http.get<ScoringSettings>('/v1/admin/scoring')).data,
    enabled: admin,
    retry: (n, e) => !(e instanceof ApiError && (e.status === 403 || e.status === 404)) && n < 2,
  });
  const save = useMutation({
    mutationFn: async (rule_packs: string[]) => (await http.put<ScoringSettings>('/v1/admin/scoring', { rule_packs })).data,
    onSuccess: (d) => qc.setQueryData(KEY, d),
  });
  if (!admin) return null;
  if (q.isError) return null; // not served yet, or not permitted: the policy section simply has no scoring options
  const d = q.data;
  async function toggle(p: RulePack, on: boolean) {
    if (!d) return;
    const next = on ? [...d.rule_packs, p.id] : d.rule_packs.filter((x) => x !== p.id);
    try {
      const r = await save.mutateAsync(next);
      toast({ tone: on ? 'info' : 'success', title: on ? `Rule pack ${p.id} enabled` : `Rule pack ${p.id} disabled`, description: `Effective policy: ${r.effective_policy_version ?? r.policy_version ?? 'default'}. Audited.` });
    } catch (e) {
      fromError(e, 'Could not change the rule packs');
    }
  }
  return (
    <Panel title="Scoring policy" icon={Scale} id="ai-scoring" actions={d?.updated_at ? <span className="text-xs text-subtle">{d.updated_by ? actorLabel(d.updated_by) : ''} · <Time iso={d.updated_at} /></span> : undefined}>
      {!d ? <LoadingRows rows={2} /> : (
        <div className="space-y-3">
          <p className="text-sm">
            Default policy <span className="font-mono">{d.policy_version ?? '—'}</span>
            {d.effective_policy_version && d.effective_policy_version !== d.policy_version && <> · effective <span className="font-mono">{d.effective_policy_version}</span></>}
          </p>
          {d.available.length === 0 ? <p className="text-sm text-subtle">No optional rule packs are available.</p> : d.available.map((p) => {
            const st = packStatus(p.status);
            return (
              <div key={p.id} className="rounded-lg border border-line/20 p-3">
                <Switch checked={p.enabled} disabled={save.isPending || ro} onChange={(v) => void toggle(p, v)} label={`Rule pack ${p.id}`}>
                  <span className="mb-1 flex flex-wrap items-center gap-1.5"><Pill tone={st.tone}>{st.label}</Pill><span className="text-xs text-subtle">opt-in</span></span>
                  {p.why}
                  {p.rules.length > 0 && <span className="mt-1 block font-mono text-[11px] text-subtle">{p.rules.join(' · ')}</span>}
                </Switch>
              </div>
            );
          })}
          {ro && <p role="note" className="text-xs text-muted">{READ_ONLY_ADMIN}</p>}
          {d.note && <p className="text-xs text-subtle">{d.note}</p>}
        </div>
      )}
    </Panel>
  );
}
