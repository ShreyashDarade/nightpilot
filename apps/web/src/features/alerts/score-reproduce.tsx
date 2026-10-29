import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, FlaskConical, TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import { http } from '@/api/client';
import { Button } from '@/components/ui/button';
import { ErrorState } from '@/components/ui/feedback';

/** GET /v1/alerts/{id}/score/reproduce (FR-007): recompute the score from its recorded inputs and policy. Read-only. */
export interface ScoreReproduction {
  match: boolean;
  policy_version: string;
  policy_known: boolean;
  /** "recorded": inputs stored with the score; "reconstructed": looked up now (may differ for that reason alone) */
  inputs_source: 'recorded' | 'reconstructed' | string;
  events_used: number;
  events_at_scoring?: number | null;
  diff: { field: string; recorded?: unknown; recomputed?: unknown }[];
  notes: string[];
  recorded: Record<string, unknown>;
  recomputed?: Record<string, unknown> | null;
}

const show = (v: unknown) => (v == null ? '—' : typeof v === 'object' ? JSON.stringify(v) : String(v));

/** One-line verdict for the reproduction result. */
export function reproductionVerdict(r: ScoreReproduction): { ok: boolean; text: string } {
  if (!r.policy_known) return { ok: false, text: `Policy ${r.policy_version} is no longer available, so the score cannot be recomputed.` };
  if (r.match) return { ok: true, text: `Reproduced: the same score under ${r.policy_version} from ${r.inputs_source} inputs (${r.events_used} event${r.events_used === 1 ? '' : 's'}).` };
  return { ok: false, text: `Differs in ${r.diff.length} field${r.diff.length === 1 ? '' : 's'}${r.inputs_source === 'reconstructed' ? ' (inputs were reconstructed now, which alone can explain a difference)' : ''}.` };
}

export function ScoreReproduce({ alertId }: { alertId: string }) {
  const [on, setOn] = useState(false);
  const q = useQuery({ queryKey: ['score-reproduce', alertId] as const, queryFn: async () => (await http.get<ScoreReproduction>(`/v1/alerts/${alertId}/score/reproduce`)).data, enabled: on, retry: false, staleTime: 60_000 });
  const r = q.data;
  const v = r ? reproductionVerdict(r) : null;
  return (
    <div className="mt-3 border-t border-line/15 pt-3">
      <Button size="xs" variant="outline" onClick={() => (on ? void q.refetch() : setOn(true))} loading={q.isFetching}><FlaskConical className="h-3 w-3" aria-hidden /> Reproduce score</Button>
      <span className="ml-2 text-xs text-subtle">Recomputes from the recorded inputs and policy version. Nothing is changed.</span>
      {q.isError && <div className="mt-2"><ErrorState error={q.error} compact /></div>}
      {r && v && (
        <div role="status" className="mt-2 text-sm">
          <p className={v.ok ? 'flex items-center gap-1.5 text-ok' : 'flex items-center gap-1.5 text-warn'}>{v.ok ? <CheckCircle2 className="h-4 w-4" aria-hidden /> : <TriangleAlert className="h-4 w-4" aria-hidden />}{v.text}</p>
          {r.diff.length > 0 && (
            <table className="mt-1.5 w-full text-xs" aria-label="Score differences">
              <thead><tr className="text-left text-subtle"><th scope="col" className="py-0.5 font-medium">Field</th><th scope="col" className="py-0.5 font-medium">Recorded</th><th scope="col" className="py-0.5 font-medium">Recomputed</th></tr></thead>
              <tbody>{r.diff.map((d) => <tr key={d.field}><td className="py-0.5 font-mono">{d.field}</td><td className="py-0.5 font-mono text-muted">{show(d.recorded)}</td><td className="py-0.5 font-mono text-muted">{show(d.recomputed)}</td></tr>)}</tbody>
            </table>
          )}
          {r.notes.length > 0 && <ul className="mt-1 list-disc pl-5 text-xs text-subtle">{r.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
        </div>
      )}
    </div>
  );
}
