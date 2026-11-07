import { AlertTriangle, Clock, Info, Network, Plus, RotateCcw, Trash2 } from 'lucide-react';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { ApiError, isReauthRequired } from '@/api/client';
import { useNetworkLabels, useSaveNetworkLabels } from '@/api/hooks/admin';
import { NETWORK_LABELS } from '@/api/types';
import { Pill } from '@/components/badges';
import { Panel } from '@/components/panel';
import { clearReauth, useReauth } from '@/components/reauth';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Input, Select } from '@/components/ui/form';
import { cn } from '@/lib/ui/cn';
import { LABEL_HINT, MAX_ENTRIES, MAX_NOTE, blankDraft, isExpired, labelText, serverIssues, toDraft, toLocalInput, toEntries, validate, type Draft, type Field, type RowIssues } from '@/lib/domain/network-labels';
import { READ_ONLY_ADMIN } from '@/lib/auth/permissions';

const EXPIRED_TIP = 'Expired entries are ignored by detection. Extend the date or remove the row; the server rejects a past expiry on save.';

/** Row-level and field-level problems, keyed by draft key, from the server's last 422. */
type Server = { rows: Record<string, RowIssues & { row?: string }>; list: string | null };
const NO_SERVER: Server = { rows: {}, list: null };

function CellError({ id, text }: { id: string; text?: string }) {
  if (!text) return null;
  return (
    <p id={id} className="mt-1 flex items-start gap-1 text-xs text-sev-critical">
      <AlertTriangle className="mt-px h-3 w-3 shrink-0" aria-hidden />
      <span>{text}</span>
    </p>
  );
}

/**
 * Administration → Data & compliance → Network labels (api.md "Network labels"): addresses labelled Shared egress or
 * Authorized scanner are not counted toward password-spray detection. Admin edits (re-authentication required), the
 * auditor reads.
 */
export function NetworkLabelsTab({ readOnly }: { readOnly: boolean }) {
  const q = useNetworkLabels();
  const save = useSaveNetworkLabels();
  const { toast } = useToast();
  const { ensure, dialog } = useReauth();
  const [rows, setRows] = useState<Draft[]>([]);
  const [attempted, setAttempted] = useState(false);
  const [server, setServer] = useState<Server>(NO_SERVER);
  const [failure, setFailure] = useState<string | null>(null);
  const focusKey = useRef<string | null>(null);
  const summaryRef = useRef<HTMLDivElement>(null);
  const uid = useId();
  const data = q.data;

  // load (and reload after a save) from the server's normalised list
  useEffect(() => {
    if (!data) return;
    setRows(data.entries.map(toDraft));
    setServer(NO_SERVER);
    setAttempted(false);
    setFailure(null);
  }, [data?.version, data?.updated_at]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!focusKey.current) return;
    document.getElementById(`${uid}-${focusKey.current}-cidr`)?.focus();
    focusKey.current = null;
  }, [rows.length, uid]);

  const checked = useMemo(() => validate(rows, Date.now(), attempted), [rows, attempted]);
  const dirty = useMemo(() => {
    const cur = JSON.stringify(toEntries(rows));
    return cur !== JSON.stringify((data?.entries ?? []).map((e) => ({ cidr: e.cidr.trim(), label: e.label, note: e.note?.trim() || null, expires_at: e.expires_at ?? null })));
  }, [rows, data]);

  if (q.isLoading) return <LoadingRows rows={3} />;
  if (q.isError) return <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div>;
  if (!data) return null;

  const edit = (key: string, patch: Partial<Draft>, field: Field) => {
    setRows((rs) => rs.map((r) => (r.key === key ? { ...r, ...patch } : r)));
    // a server complaint about this cell is stale once the user changes it
    setServer((s) => (s.rows[key] ? { ...s, rows: { ...s.rows, [key]: { ...s.rows[key], [field]: undefined, row: undefined } } } : s));
  };
  const add = () => {
    const d = blankDraft();
    focusKey.current = d.key;
    setRows((rs) => [...rs, d]);
  };
  const remove = (key: string) => setRows((rs) => rs.filter((r) => r.key !== key));
  const discard = () => {
    setRows(data.entries.map(toDraft));
    setServer(NO_SERVER);
    setAttempted(false);
    setFailure(null);
  };

  const issue = (r: Draft, f: Field): string | undefined => checked.rows[r.key]?.[f] ?? server.rows[r.key]?.[f] ?? (f === 'cidr' ? server.rows[r.key]?.row : undefined);
  const problems = rows.reduce((n, r) => n + (['cidr', 'label', 'note', 'expires_at'] as Field[]).filter((f) => issue(r, f)).length, 0) + (checked.list || server.list ? 1 : 0);

  async function submit() {
    setAttempted(true);
    setFailure(null);
    const v = validate(rows, Date.now(), true);
    if (v.count > 0) {
      setServer(NO_SERVER);
      requestAnimationFrame(() => summaryRef.current?.focus());
      return;
    }
    const sent = rows;
    const entries = toEntries(sent);
    try {
      const token = await ensure('Confirm your identity to change which addresses password-spray detection ignores.');
      if (!token) {
        toast({ tone: 'info', title: 'Labels not saved', description: 'Re-authentication was cancelled. Your edits are still here.' });
        return;
      }
      try {
        await save.mutateAsync({ entries, reauthToken: token });
      } catch (err) {
        if (!isReauthRequired(err)) throw err;
        clearReauth(); // the cached token expired: ask once more, then retry the same list
        const again = await ensure('Your re-authentication expired. Confirm your password again to save the labels.');
        if (!again) return;
        await save.mutateAsync({ entries, reauthToken: again });
      }
      toast({ tone: 'success', title: 'Network labels saved', description: `${entries.length} ${entries.length === 1 ? 'entry' : 'entries'}. Labels apply the next time an alert is scored.` });
    } catch (err) {
      if (err instanceof ApiError && err.status === 422) {
        // always trust the server: show its message on the row/field it names
        const si = serverIssues(err.message, err.details);
        const next: Server = { rows: {}, list: si.list };
        for (const it of si.rows) {
          const target = sent[it.index];
          if (!target) {
            next.list = next.list ?? it.message;
            continue;
          }
          const cur = (next.rows[target.key] ??= {});
          if (it.field) cur[it.field] = it.message;
          else cur.row = it.message;
        }
        setServer(next);
        setFailure(err.message);
        requestAnimationFrame(() => summaryRef.current?.focus());
      } else {
        const msg = err instanceof Error ? err.message : 'The labels could not be saved.';
        setFailure(msg);
        toast({ tone: 'error', title: 'Could not save the network labels', description: msg, requestId: err instanceof ApiError ? err.requestId : undefined });
      }
    }
  }

  const atLimit = rows.length >= MAX_ENTRIES;
  const summaryText = failure
    ? `The server rejected the list: ${failure}`
    : problems > 0 && attempted
      ? `Fix ${problems} ${problems === 1 ? 'problem' : 'problems'} before saving.`
      : null;

  return (
    <Panel
      title="Network labels"
      icon={Network}
      actions={
        <span className="flex items-center gap-3 text-xs text-subtle">
          <span>{rows.length} / {MAX_ENTRIES} entries</span>
          <span>v{data.version}{data.updated_at ? <> · <Time iso={data.updated_at} /></> : null}{data.updated_by ? <> · by <span className="font-mono">{data.updated_by}</span></> : null}</span>
        </span>
      }
    >
      <div className="space-y-4">
        <p className="text-sm text-muted">
          Addresses labelled <strong className="font-medium text-fg">Shared egress</strong> (office NAT, VPN, SSO, proxy) or <strong className="font-medium text-fg">Authorized scanner</strong> are not counted toward
          password-spray detection. Without a label, many sign-in failures from one shared address look like an attack. The change takes effect the next time an alert is scored; past events are not relabelled.
        </p>
        {!data.pack_enabled && (
          <p role="note" className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm text-fg">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" aria-hidden />
            <span><strong className="font-medium">Not active yet.</strong> These labels have no effect until this tenant&apos;s risk policy enables the password-spray signal. You can still prepare them now.</span>
          </p>
        )}
        {readOnly && <p role="note" className="flex items-start gap-2 text-xs text-muted"><Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />{READ_ONLY_ADMIN}</p>}

        <div ref={summaryRef} tabIndex={-1} role={summaryText ? 'alert' : undefined} className={cn('outline-none', summaryText && 'rounded-lg border border-sev-critical/40 bg-sev-critical/10 p-3 text-sm')}>
          {summaryText && <><AlertTriangle className="mr-1.5 inline h-4 w-4 text-sev-critical" aria-hidden /><span>{summaryText}</span></>}
          {(checked.list || server.list) && <p className="mt-1 text-sev-critical">{checked.list ?? server.list}</p>}
        </div>

        {rows.length === 0 ? (
          <EmptyState icon={Network} title="No labelled addresses">
            {readOnly ? 'This tenant has not labelled any addresses.' : 'Add the office, VPN or scanner addresses that should not count toward password-spray detection.'}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[46rem] text-left text-sm">
              <caption className="sr-only">Labelled addresses. {readOnly ? 'Read-only.' : 'Edit the cells, then save the whole list.'}</caption>
              <thead>
                <tr className="text-xs text-subtle">
                  <th scope="col" className="w-10 px-2 py-2 font-medium">#</th>
                  <th scope="col" className="px-2 py-2 font-medium">Address or CIDR</th>
                  <th scope="col" className="px-2 py-2 font-medium">Label</th>
                  <th scope="col" className="px-2 py-2 font-medium">Note</th>
                  <th scope="col" className="px-2 py-2 font-medium">Expires (optional)</th>
                  {!readOnly && <th scope="col" className="w-12 px-2 py-2"><span className="sr-only">Remove</span></th>}
                </tr>
              </thead>
              <tbody>
                {rows.map((r, i) => {
                  const n = i + 1;
                  const id = `${uid}-${r.key}`;
                  const expired = isExpired(r.origIso) && r.expires === toLocalInput(r.origIso);
                  const cidrErr = issue(r, 'cidr');
                  const labelErr = issue(r, 'label');
                  const noteErr = issue(r, 'note');
                  const expErr = issue(r, 'expires_at');
                  return (
                    <tr key={r.key} className="border-t border-line/15 align-top">
                      <th scope="row" className="px-2 py-2 text-xs font-normal text-subtle">{n}</th>
                      <td className="px-2 py-2">
                        {readOnly ? <span className="font-mono">{r.cidr}</span> : (
                          <Input id={`${id}-cidr`} value={r.cidr} onChange={(e) => edit(r.key, { cidr: e.target.value }, 'cidr')} aria-label={`Address or CIDR, row ${n}`} aria-invalid={cidrErr ? true : undefined} aria-describedby={cidrErr ? `${id}-cidr-e` : undefined} className="font-mono" placeholder="203.0.113.0/24" spellCheck={false} autoComplete="off" />
                        )}
                        <CellError id={`${id}-cidr-e`} text={cidrErr} />
                      </td>
                      <td className="px-2 py-2">
                        {readOnly ? <Pill tone="cyan" title={LABEL_HINT[r.label]}>{labelText(r.label)}</Pill> : (
                          <Select id={`${id}-label`} value={r.label} onChange={(e) => edit(r.key, { label: e.target.value }, 'label')} aria-label={`Label, row ${n}`} aria-invalid={labelErr ? true : undefined} aria-describedby={labelErr ? `${id}-label-e` : undefined}>
                            {NETWORK_LABELS.map((l) => <option key={l} value={l}>{labelText(l)}</option>)}
                            {!(NETWORK_LABELS as readonly string[]).includes(r.label) && <option value={r.label}>{r.label}</option>}
                          </Select>
                        )}
                        <CellError id={`${id}-label-e`} text={labelErr} />
                      </td>
                      <td className="px-2 py-2">
                        {readOnly ? <span className="text-muted">{r.note || '—'}</span> : (
                          <Input id={`${id}-note`} value={r.note} onChange={(e) => edit(r.key, { note: e.target.value }, 'note')} aria-label={`Note, row ${n}`} aria-invalid={noteErr ? true : undefined} aria-describedby={noteErr ? `${id}-note-e` : undefined} maxLength={MAX_NOTE + 50} placeholder="HQ NAT gateway" autoComplete="off" />
                        )}
                        <CellError id={`${id}-note-e`} text={noteErr} />
                      </td>
                      <td className="px-2 py-2">
                        {readOnly ? <span className="text-muted">{r.origIso ? <Time iso={r.origIso} /> : 'Never'}</span> : (
                          <Input id={`${id}-exp`} type="datetime-local" value={r.expires} onChange={(e) => edit(r.key, { expires: e.target.value }, 'expires_at')} aria-label={`Expires, row ${n} (optional, your local time)`} aria-invalid={expErr ? true : undefined} aria-describedby={expErr ? `${id}-exp-e` : undefined} />
                        )}
                        {expired && <Pill tone="warn" icon={Clock} className="mt-1" title={EXPIRED_TIP}>Expired: ignored</Pill>}
                        <CellError id={`${id}-exp-e`} text={expErr} />
                      </td>
                      {!readOnly && (
                        <td className="px-2 py-2 text-right">
                          <Button size="xs" variant="ghost" onClick={() => remove(r.key)} aria-label={`Remove row ${n}${r.cidr.trim() ? ` (${r.cidr.trim()})` : ''}`}><Trash2 className="h-3.5 w-3.5" aria-hidden /></Button>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {!readOnly && (
          <div className="flex flex-wrap items-center gap-2 border-t border-line/15 pt-3">
            <Button onClick={add} disabled={atLimit}><Plus className="h-4 w-4" aria-hidden /> Add address</Button>
            <Button variant="primary" onClick={() => void submit()} loading={save.isPending} disabled={!dirty}>Save labels</Button>
            <Button variant="ghost" onClick={discard} disabled={!dirty || save.isPending}><RotateCcw className="h-4 w-4" aria-hidden /> Discard changes</Button>
            <span className="text-xs text-subtle">{dirty ? 'Unsaved changes. Saving replaces the whole list and asks you to confirm your identity.' : 'Saving replaces the whole list.'}</span>
          </div>
        )}
        {dialog}
      </div>
    </Panel>
  );
}
