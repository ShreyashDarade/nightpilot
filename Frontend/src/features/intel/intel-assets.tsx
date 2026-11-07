import { Link } from '@tanstack/react-router';
import { Bug, Server } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useAsset, useAssets, useVulnerabilities } from '@/api/hooks/hunting-intel-reports';
import type { AssetRecord, ExploitedStatus, PatchState, VulnerabilityRecord } from '@/api/types';
import { entityIcon } from '@/components/entity';
import { SeverityBadge } from '@/components/badges';
import { Panel, Stat } from '@/components/panel';
import { Time } from '@/components/time';
import { EmptyState, ErrorState, LoadingRows } from '@/components/ui/feedback';
import { Input, Select } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { CriticalityBar, CvssBadge, ExploitedChip, PatchPill, exploitedMeta, patchMeta } from './intel-shared';

const kindLabel: Record<AssetRecord['kind'], string> = { host: 'Host', user: 'User', cloud_resource: 'Cloud resource' };

function VulnTable({ rows, onAsset, showAsset = true }: { rows: VulnerabilityRecord[]; onAsset?: (id: string) => void; showAsset?: boolean }) {
  const sorted = [...rows].sort((a, b) => Number(b.exploited_status === 'known_exploited') - Number(a.exploited_status === 'known_exploited') || (b.cvss ?? -1) - (a.cvss ?? -1));
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[760px] text-sm" aria-label="Vulnerabilities">
        <thead>
          <tr className="border-b border-line/20 text-left">
            {['CVE', 'CVSS', 'Exploited', 'Patch state', ...(showAsset ? ['Asset'] : []), 'Observed'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}
          </tr>
        </thead>
        <tbody>
          {sorted.map((v) => (
            <tr key={v.id} className={cn('border-b border-line/10 align-top', v.exploited_status === 'known_exploited' && v.patch_state !== 'patched' && 'bg-sev-critical/[0.05]')}>
              <td className="max-w-[22rem] px-4 py-2"><span className="font-mono text-xs font-semibold">{v.cve_id}</span>{v.summary && <span className="mt-0.5 block text-xs text-muted">{v.summary}</span>}</td>
              <td className="px-4 py-2"><CvssBadge score={v.cvss} /></td>
              <td className="px-4 py-2"><ExploitedChip status={v.exploited_status} /></td>
              <td className="px-4 py-2"><PatchPill state={v.patch_state} /></td>
              {showAsset && (
                <td className="px-4 py-2">
                  {onAsset ? <button type="button" onClick={() => onAsset(v.asset_id)} className="font-mono text-xs text-cyan-text hover:underline">{v.asset_value}</button> : <span className="font-mono text-xs">{v.asset_value}</span>}
                </td>
              )}
              <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={v.observed_at} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function AssetDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useAsset(id);
  const a = q.data;
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={a?.value ?? id} description={a ? `${kindLabel[a.kind]} · source ${a.source}` : 'Loading asset'} width="max-w-3xl">
      {q.isLoading ? <LoadingRows rows={4} /> : q.isError ? <ErrorState error={q.error} compact /> : a ? (
        <div className="space-y-4">
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Stat label="Criticality"><CriticalityBar value={a.criticality} /></Stat>
            <Stat label="Owner">{a.owner ?? <span className="text-subtle">Unassigned</span>}</Stat>
            <Stat label="Open alerts">{a.open_alert_count}</Stat>
            <Stat label="Open vulnerabilities">{a.open_vulnerability_count}</Stat>
          </dl>
          {a.labels.length > 0 && <p className="flex flex-wrap gap-1.5">{a.labels.map((l) => <span key={l} className="rounded bg-fg/[0.07] px-1.5 py-0.5 font-mono text-[11px]">{l}</span>)}</p>}
          <section>
            <h3 className="label-caps mb-1.5">Alerts ({a.alerts.length})</h3>
            {a.alerts.length === 0 ? <p className="text-sm text-subtle">No alerts on this asset.</p> : (
              <ul className="divide-y divide-line/10 rounded-lg border border-line/20">
                {a.alerts.map((x) => (
                  <li key={x.id}>
                    <Link to="/alerts/$alertId" params={{ alertId: x.id }} className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-fg/[0.04]">
                      <SeverityBadge priority={x.priority} />
                      <span className="min-w-0 flex-1 truncate">{x.title}</span>
                      <span className="text-xs text-subtle">{x.status}</span>
                      <Time iso={x.last_seen} className="text-xs text-subtle" />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section>
            <h3 className="label-caps mb-1.5">Vulnerabilities ({a.vulnerabilities.length})</h3>
            {a.vulnerabilities.length === 0 ? <p className="text-sm text-subtle">No vulnerabilities recorded.</p> : <div className="-mx-4"><VulnTable rows={a.vulnerabilities} showAsset={false} /></div>}
          </section>
        </div>
      ) : null}
    </Dialog>
  );
}

export function AssetsTab({ onAsset }: { onAsset: (id: string) => void }) {
  const [kind, setKind] = useState('');
  const [text, setText] = useState('');
  const [min, setMin] = useState('');
  const q = useAssets({ kind: kind || undefined, q: text.trim() || undefined, min_criticality: min ? Number(min) : undefined });
  const rows = useMemo(() => [...(q.data ?? [])].sort((a, b) => (b.criticality ?? -1) - (a.criticality ?? -1) || b.open_alert_count - a.open_alert_count), [q.data]);
  return (
    <Panel title="Assets" icon={Server} bodyClassName="p-0" actions={<span className="text-xs text-subtle">{rows.length} assets</span>}>
      <div className="flex flex-wrap gap-2 border-b border-line/15 p-3">
        <Select aria-label="Asset kind" value={kind} onChange={(e) => setKind(e.target.value)} className="w-44">
          <option value="">All kinds</option>
          {(Object.keys(kindLabel) as AssetRecord['kind'][]).map((k) => <option key={k} value={k}>{kindLabel[k]}</option>)}
        </Select>
        <Select aria-label="Minimum criticality" value={min} onChange={(e) => setMin(e.target.value)} className="w-48">
          <option value="">Any criticality</option>
          {[90, 80, 70, 50].map((n) => <option key={n} value={n}>Criticality ≥ {n}</option>)}
        </Select>
        <Input aria-label="Search assets" value={text} onChange={(e) => setText(e.target.value)} placeholder="Name, label or owner" className="w-60" />
      </div>
      {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? (
        <EmptyState icon={Server} title="No assets match" />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[880px] text-sm" aria-label="Assets">
            <thead>
              <tr className="border-b border-line/20 text-left">
                {['Asset', 'Criticality', 'Labels', 'Owner', 'Open alerts', 'Open vulns', 'Updated'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => {
                const Icon = entityIcon[a.kind];
                return (
                  <tr key={a.id} className="border-b border-line/10 hover:bg-fg/[0.04]">
                    <td className="max-w-[18rem] px-4 py-2">
                      <button type="button" onClick={() => onAsset(a.id)} className="flex max-w-full items-center gap-2 text-left" aria-label={`Open asset ${a.value}`}>
                        <Icon className="h-4 w-4 shrink-0 text-cyan-text" aria-hidden />
                        <span className="truncate font-mono text-xs text-cyan-text hover:underline">{a.value}</span>
                      </button>
                      <span className="ml-6 text-[11px] text-subtle">{kindLabel[a.kind]} · {a.source}</span>
                    </td>
                    <td className="px-4 py-2"><CriticalityBar value={a.criticality} /></td>
                    <td className="max-w-[14rem] px-4 py-2"><span className="flex flex-wrap gap-1">{a.labels.map((l) => <span key={l} className="rounded bg-fg/[0.07] px-1.5 font-mono text-[11px]">{l}</span>)}</span></td>
                    <td className="px-4 py-2 text-xs text-muted">{a.owner ?? '—'}</td>
                    <td className={cn('num px-4 py-2 text-sm', a.open_alert_count > 0 && 'font-semibold text-warn')}>{a.open_alert_count}</td>
                    <td className={cn('num px-4 py-2 text-sm', a.open_vulnerability_count > 0 && 'font-semibold text-sev-high')}>{a.open_vulnerability_count}</td>
                    <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={a.updated_at} /></td>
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

export function VulnerabilitiesTab({ onAsset }: { onAsset: (id: string) => void }) {
  const [ex, setEx] = useState('');
  const [patch, setPatch] = useState('');
  const q = useVulnerabilities({ exploited_status: ex || undefined, patch_state: patch || undefined });
  const rows = q.data ?? [];
  const kev = rows.filter((v) => v.exploited_status === 'known_exploited' && v.patch_state !== 'patched' && v.patch_state !== 'mitigated').length;
  return (
    <Panel title="Vulnerabilities" icon={Bug} bodyClassName="p-0" actions={<span className="text-xs text-subtle">{rows.length} findings{kev ? <> · <strong className="text-sev-critical">{kev} known exploited and open</strong></> : null}</span>}>
      <div className="flex flex-wrap gap-2 border-b border-line/15 p-3">
        <Select aria-label="Exploited status" value={ex} onChange={(e) => setEx(e.target.value)} className="w-48">
          <option value="">Any exploit status</option>
          {(Object.keys(exploitedMeta) as ExploitedStatus[]).map((k) => <option key={k} value={k}>{exploitedMeta[k].label}</option>)}
        </Select>
        <Select aria-label="Patch state" value={patch} onChange={(e) => setPatch(e.target.value)} className="w-44">
          <option value="">Any patch state</option>
          {(Object.keys(patchMeta) as PatchState[]).map((k) => <option key={k} value={k}>{patchMeta[k].label}</option>)}
        </Select>
      </div>
      {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? (
        <EmptyState icon={Bug} title="No vulnerabilities match" />
      ) : (
        <VulnTable rows={rows} onAsset={onAsset} />
      )}
    </Panel>
  );
}
