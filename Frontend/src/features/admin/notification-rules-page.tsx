import { Link } from '@tanstack/react-router';
import { BellRing, ListChecks, Plus, Send, ShieldCheck, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { useChannels } from '@/api/hooks/admin';
import { useNotificationRuleMutations, useNotificationRules, useRuleDeliveries } from '@/api/hooks/detectors';
import type { NotificationChannel } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { denyReason } from '@/lib/auth/permissions';
import { CATEGORIES, SEVERITIES, channelKindText, matchText, severityLabel, splitList, type Category, type NotificationRule, type Severity } from '@/lib/domain/detectors';
import { useIntentKey } from '@/lib/domain/intent';
import { deliveryStateText, failureText } from '@/lib/domain/notification-delivery';
import { deliveryTone, isTestDelivery } from './notifications-page';

/** Lowest first in the dropdown: "Informational" ... "Critical". */
const SEVERITY_ASCENDING: Severity[] = [...SEVERITIES].reverse();

function CreateDialog({ channels, onClose }: { channels: NotificationChannel[]; onClose: () => void }) {
  const m = useNotificationRuleMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const usable = channels.filter((c) => c.enabled);
  const [name, setName] = useState('');
  const [cats, setCats] = useState<Category[]>([]);
  const [minSeverity, setMinSeverity] = useState<Severity>('high');
  const [detectors, setDetectors] = useState('');
  const [channelId, setChannelId] = useState(usable[0]?.id ?? '');
  const [enabled, setEnabled] = useState(true);
  const valid = name.trim().length > 0 && channelId !== '';

  async function save() {
    if (!valid) return;
    try {
      const rule = await m.create.mutateAsync({ name: name.trim(), match: { categories: cats, min_severity: minSeverity, detector_ids: splitList(detectors) }, channel_id: channelId, enabled, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'Rule created', description: `${rule.name} is ${rule.enabled ? 'on' : 'saved but switched off'}.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not create the rule');
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Create a notification rule" width="max-w-xl"
      description="Send a message to one of your notification channels when a threat detector raises a finding that matches."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.create.isPending} disabled={!valid}>Create rule</Button></>}>
      <form className="space-y-4" autoComplete="off" onSubmit={(e) => e.preventDefault()}>
        <Field label="Name" hint="Shown in the rule list and the delivery log. Each rule needs its own name.">{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} placeholder="Page the on-call about intrusions" />}</Field>
        <fieldset>
          <legend className="mb-1.5 text-xs font-medium text-muted">Categories</legend>
          <div className="grid gap-1.5 sm:grid-cols-2">
            {CATEGORIES.map((c) => (
              <label key={c.id} className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={cats.includes(c.id)} onChange={(e) => setCats(e.target.checked ? [...cats, c.id] : cats.filter((x) => x !== c.id))} className="h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" />
                {c.title}
              </label>
            ))}
          </div>
          <p className="mt-1 text-xs text-subtle">Tick none to be told about every category.</p>
        </fieldset>
        <Field label="Minimum severity" hint="Findings at this severity or worse are sent.">
          {(p) => <Select {...p} value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as Severity)}>{SEVERITY_ASCENDING.map((s) => <option key={s} value={s}>{severityLabel(s)}</option>)}</Select>}
        </Field>
        <Field label="Only these detectors (optional)" hint="Comma-separated detector ids, for example implant.c2_pipe, ai_agent.egress (each detector's id is shown on its card, on the Detectors tab of its category). Leave empty for all detectors in the chosen categories.">
          {(p) => <Input {...p} value={detectors} onChange={(e) => setDetectors(e.target.value)} className="font-mono" spellCheck={false} />}
        </Field>
        {usable.length === 0 ? (
          <p role="alert" className="rounded-lg border border-warn/40 bg-warn/10 p-3 text-sm text-warn">
            There is no enabled notification channel to send to. <Link to="/admin/notifications" className="font-medium underline">Create a channel first</Link>.
          </p>
        ) : (
          <Field label="Send to channel" hint="Only enabled channels are listed. Channels are set up under Notifications.">
            {(p) => <Select {...p} value={channelId} onChange={(e) => setChannelId(e.target.value)}>{usable.map((c) => <option key={c.id} value={c.id}>{c.name} ({channelKindText(c.kind)})</option>)}</Select>}
          </Field>
        )}
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} className="h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" />
          Rule is enabled
        </label>
      </form>
    </Dialog>
  );
}

function DeleteDialog({ rule, onClose }: { rule: NotificationRule; onClose: () => void }) {
  const m = useNotificationRuleMutations();
  const { toast, fromError } = useToast();
  async function remove() {
    try {
      await m.remove.mutateAsync(rule.id);
      toast({ tone: 'success', title: 'Rule deleted', description: `${rule.name} no longer sends anything.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not delete the rule');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Delete rule ${rule.name}?`} description="It stops sending immediately. Past deliveries stay in the delivery log."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="danger" onClick={() => void remove()} loading={m.remove.isPending}><Trash2 className="h-4 w-4" aria-hidden /> Delete rule</Button></>} />
  );
}

/** One rule's deliveries, read only while its panel is open. Same columns as the channel delivery log. */
function RuleDeliveries({ rule }: { rule: NotificationRule }) {
  const q = useRuleDeliveries(rule.id);
  return (
    <div className="border-t border-line/15 bg-void/30" data-testid="rule-deliveries" data-rule-id={rule.id}>
      <p className="px-4 pt-3 text-xs font-medium text-muted">Delivery log for {rule.name}</p>
      {q.isLoading ? <LoadingRows className="p-4" rows={2} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-sm" aria-label={`Deliveries of ${rule.name}`}>
            <thead><tr className="border-b border-line/20 text-left">{['When', 'Event', 'Status', 'Attempts', 'Detail'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {(q.data ?? []).map((d) => (
                <tr key={d.id} className="border-b border-line/10" data-delivery-id={d.id}>
                  <td className="whitespace-nowrap px-4 py-1.5 text-xs text-subtle"><Time iso={d.created_at} /></td>
                  <td className="px-4 py-1.5 font-mono text-xs">{d.event}{isTestDelivery(d) && <Pill tone="cyan" className="ml-2">Test</Pill>}</td>
                  <td className="px-4 py-1.5">
                    <Pill tone={deliveryTone(d.status)} title={deliveryStateText(d.status, d.attempts)}>{d.status}</Pill>
                    {d.status === 'retrying' && d.next_attempt_at && <span className="block text-[11px] text-subtle">next attempt <Time iso={d.next_attempt_at} /></span>}
                    {d.status === 'delivered' && d.delivered_at && <span className="block text-[11px] text-subtle"><Time iso={d.delivered_at} /></span>}
                  </td>
                  <td className="num px-4 py-1.5">{d.attempts}</td>
                  <td className="px-4 py-1.5 text-xs text-muted">
                    {d.summary && <span className="block text-fg [overflow-wrap:anywhere]">{d.summary}</span>}
                    {d.status !== 'delivered' && failureText(d.last_error_category)}{d.last_http_status ? ` HTTP ${d.last_http_status}` : ''}
                    <span className="block font-mono text-[11px] text-subtle">{d.id}</span>
                  </td>
                </tr>
              ))}
              {!q.data?.length && <tr><td colSpan={5} className="px-4 py-3 text-subtle">No deliveries yet for this rule.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function RulesView() {
  const q = useNotificationRules();
  const ch = useChannels();
  const m = useNotificationRuleMutations();
  const { toast, fromError } = useToast();
  const [adding, setAdding] = useState(false);
  const [deleting, setDeleting] = useState<NotificationRule | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const channels = ch.data ?? [];
  const rules = q.data ?? [];

  async function sendTest(r: NotificationRule) {
    try {
      const d = await m.test.mutateAsync({ id: r.id });
      toast({ tone: 'success', title: 'Test sent', description: `${r.name} · delivery ${d.delivery_id}` });
      setOpenId(r.id);
    } catch (e) {
      fromError(e, 'The test could not be sent');
    }
  }

  return (
    <>
      <PageHeader eyebrow="Administration" title="Notification rules"
        subtitle="Tell a notification channel when a threat detector finds something: choose the kinds of finding, how serious it must be, and where the message goes."
        actions={<Button variant="primary" onClick={() => setAdding(true)}><Plus className="h-4 w-4" aria-hidden /> Create rule</Button>} />
      <Panel title={`Rules${q.data ? ` (${rules.length})` : ''}`} icon={BellRing} bodyClassName="p-0">
        {q.isLoading ? <LoadingRows className="p-4" rows={3} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rules.length === 0 ? (
          <EmptyState icon={BellRing} title="No notification rules yet" action={<Button variant="primary" size="sm" onClick={() => setAdding(true)}><Plus className="h-3.5 w-3.5" aria-hidden /> Create rule</Button>}>
            No notification rules yet. Create one to be told when a detector finds something.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-sm" aria-label="Notification rules">
              <thead><tr className="border-b border-line/20 text-left">{['Name', 'What it matches', 'Channel', 'State', 'Last fired', ''].map((h) => <th key={h || 'actions'} scope="col" className="label-caps px-4 py-2 font-medium">{h || <span className="sr-only">Actions</span>}</th>)}</tr></thead>
              {rules.map((r) => {
                const channel = channels.find((c) => c.id === r.channel_id);
                const open = openId === r.id;
                return (
                  <tbody key={r.id} data-rule-id={r.id}>
                    <tr className="border-b border-line/10 align-middle">
                      <td className="max-w-[16rem] px-4 py-2"><span className="block truncate font-medium" title={r.name}>{r.name}</span></td>
                      <td className="px-4 py-2 text-xs text-muted [overflow-wrap:anywhere]">{matchText(r.match)}</td>
                      <td className="px-4 py-2 text-xs">
                        {channel ? <><span className="block [overflow-wrap:anywhere]">{channel.name}</span><span className="block text-subtle">{channelKindText(r.channel_kind)}</span></> : ch.isLoading ? <span className="text-subtle">Loading</span> : <span className="font-medium text-warn">Channel removed</span>}
                      </td>
                      <td className="px-4 py-2"><Pill tone={r.enabled ? 'ok' : 'neutral'}>{r.enabled ? 'Enabled' : 'Disabled'}</Pill></td>
                      <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle">{r.last_fired_at ? <Time iso={r.last_fired_at} /> : 'Never fired'}</td>
                      <td className="whitespace-nowrap px-4 py-2 text-right">
                        <Button size="xs" onClick={() => void sendTest(r)} loading={m.test.isPending && m.test.variables?.id === r.id} aria-label={`Send test for ${r.name}`}><Send className="h-3 w-3" aria-hidden /> Send test</Button>
                        <Button size="xs" variant="ghost" onClick={() => setOpenId(open ? null : r.id)} aria-expanded={open} aria-label={`Delivery log for ${r.name}`}><ListChecks className="h-3 w-3" aria-hidden /> Delivery log</Button>
                        <Button size="xs" variant="ghost" onClick={() => setDeleting(r)} aria-label={`Delete ${r.name}`}><Trash2 className="h-3 w-3" aria-hidden /> Delete</Button>
                      </td>
                    </tr>
                    {open && <tr><td colSpan={6} className="p-0"><RuleDeliveries rule={r} /></td></tr>}
                  </tbody>
                );
              })}
            </table>
          </div>
        )}
      </Panel>
      <div className="mt-4">
        <Panel title="How the receiver verifies it" icon={ShieldCheck}>
          <div className="space-y-2 text-sm text-muted">
            <p>This part is for whoever builds the receiving end of a webhook; email and Slack channels need nothing here.</p>
            <p>The channels are webhook, Slack and email. A pager service is reached through its webhook: point a webhook channel at the pager&apos;s inbound URL.</p>
            <p>A webhook channel receives a JSON message of the form <code className="font-mono text-xs text-fg">{'{"type":"detection.finding","finding":{...},"tenant_id":"...","sent_at":"..."}'}</code>.</p>
            <p>Each request carries two headers: <code className="font-mono text-xs text-fg">X-TriagePilot-Timestamp</code> and <code className="font-mono text-xs text-fg">X-TriagePilot-Signature: sha256=&lt;hex&gt;</code>.</p>
            <p>The signature is <code className="font-mono text-xs text-fg">HMAC(secret, timestamp + &quot;.&quot; + body)</code>, where the secret is the channel&apos;s signing secret and the body is the raw request text. Recompute it and compare before trusting the message.</p>
          </div>
        </Panel>
      </div>
      {adding && <CreateDialog channels={channels} onClose={() => setAdding(false)} />}
      {deleting && <DeleteDialog rule={deleting} onClose={() => { if (openId === deleting.id) setOpenId(null); setDeleting(null); }} />}
    </>
  );
}

export function NotificationRulesPage() {
  const s = useSession();
  if (s.me && !s.can('manageNotifications')) return <><PageHeader eyebrow="Administration" title="Notification rules" /><div className="glass"><EmptyState icon={BellRing} title="Restricted">{denyReason.manageNotifications}</EmptyState></div></>;
  if (!s.me) return <><PageHeader eyebrow="Administration" title="Notification rules" /><LoadingRows rows={3} /></>;
  return <RulesView />;
}
