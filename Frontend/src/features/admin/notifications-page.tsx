import { BellRing, CheckCircle2, Mail, Plus, RotateCcw, Send, Slack, Webhook, XCircle } from 'lucide-react';
import { useRef, useState } from 'react';
import { useChannelMutations, useChannels, useDeliveries } from '@/api/hooks/admin';
import { CHANNEL_EVENTS, type ChannelEvent, type ChannelKind, type NotificationChannel } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Dialog, Tooltip } from '@/components/ui/overlay';
import { cn } from '@/lib/ui/cn';
import { useReauth } from '@/components/reauth';
import { useIntentKey } from '@/lib/domain/intent';
import { deliveryStateText, failureText } from '@/lib/domain/notification-delivery';
import { denyReason } from '@/lib/auth/permissions';

const KIND: Record<ChannelKind, { label: string; icon: typeof Webhook; secret: { name: string; label: string; hint: string } }> = {
  webhook: { label: 'Webhook', icon: Webhook, secret: { name: 'secret', label: 'HMAC signing secret', hint: 'Signs each delivery (X-TP-Signature). Write-only.' } },
  email: { label: 'Email', icon: Mail, secret: { name: 'smtp_password', label: 'SMTP password (optional)', hint: 'Only if this channel uses its own SMTP relay. Write-only.' } },
  slack: { label: 'Slack-compatible', icon: Slack, secret: { name: 'webhook_url', label: 'Incoming webhook URL', hint: 'The URL is itself a credential, so it is write-only.' } },
};
const EVENT_LABEL: Record<ChannelEvent, string> = {
  'page.created': 'Page created',
  'page.unacked_sla': 'Page not acknowledged within SLA',
  'incident.critical': 'Critical incident',
  'action.pending_approval': 'Action awaiting approval',
  'report.ready': 'Report ready',
  'connector.failing': 'Connector failing',
};

/** A write-only secret is never rendered back: the field starts empty, and the API only says whether one is set. */
export function SecretField({ label, hint, isSet, inputRef, onPresence, name }: { label: string; hint: string; isSet: boolean; inputRef: React.RefObject<HTMLInputElement>; onPresence?: (has: boolean) => void; name: string }) {
  return (
    <Field label={label} hint={`${hint} ${isSet ? 'A value is stored; leave blank to keep it.' : 'Not set.'}`}>
      {(p) => <Input {...p} ref={inputRef} name={name} type="password" autoComplete="new-password" spellCheck={false} defaultValue="" data-1p-ignore data-lpignore="true" placeholder={isSet ? '•••••••• (stored)' : ''} onChange={(e) => onPresence?.(e.target.value.length > 0)} className="font-mono" />}
    </Field>
  );
}

/** The e-mail channel's config as the API takes it. Blank optional fields are left out; a port that is not a whole number is sent as typed so the API says why. */
export function emailConfig(v: { to: string; smtpHost: string; smtpPort: string; tls: string; from: string; username: string }): Record<string, unknown> {
  const port = v.smtpPort.trim();
  const out: Record<string, unknown> = { to: v.to.split(/[,\s]+/).filter(Boolean), smtp_host: v.smtpHost.trim(), smtp_port: /^\d+$/.test(port) ? Number(port) : port, tls: v.tls, from: v.from.trim() };
  if (v.username.trim()) out.username = v.username.trim();
  return out;
}

/** The API's delivery states are queued, retrying, delivered and dead (given up). Only a dead delivery of a real event can be put back in the queue (a test is never retried). */
export const deliveryTone = (status: string): 'ok' | 'warn' | 'danger' => (status === 'delivered' ? 'ok' : status === 'retrying' || status === 'queued' ? 'warn' : 'danger');
/** A test delivery: flagged by the API (`test`), the old event name, or the "[TEST]" label every test message carries in its summary. */
export const isTestDelivery = (d: { event: string; test?: boolean; summary?: string }): boolean => d.test === true || d.event === 'test' || (d.summary ?? '').startsWith('[TEST]');
export const canRetryDelivery = (d: { status: string; event: string; test?: boolean; summary?: string }): boolean => d.status === 'dead' && !isTestDelivery(d);

function ChannelDialog({ channel, onClose }: { channel?: NotificationChannel; onClose: () => void }) {
  const m = useChannelMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const { ensure, dialog: reauthDialog } = useReauth();
  const [kind, setKind] = useState<ChannelKind>(channel?.kind ?? 'webhook');
  const [name, setName] = useState(channel?.name ?? '');
  const [url, setUrl] = useState(String(channel?.config.url ?? ''));
  const [to, setTo] = useState(Array.isArray(channel?.config.to) ? (channel!.config.to as string[]).join(', ') : '');
  // An e-mail channel names its own SMTP relay: the API refuses one without smtp_host, from and to.
  const [smtpHost, setSmtpHost] = useState(String(channel?.config.smtp_host ?? ''));
  const [smtpPort, setSmtpPort] = useState(String(channel?.config.smtp_port ?? '587'));
  const [tls, setTls] = useState(String(channel?.config.tls ?? 'starttls'));
  const [from, setFrom] = useState(String(channel?.config.from ?? ''));
  const [username, setUsername] = useState(String(channel?.config.username ?? ''));
  const [events, setEvents] = useState<ChannelEvent[]>(channel?.events ?? ['page.created', 'incident.critical']);
  const secretRef = useRef<HTMLInputElement>(null);
  const meta = KIND[kind];
  const isSet = !!channel?.config[`${meta.secret.name}_set`];
  async function save() {
    let secret = secretRef.current?.value ?? '';
    if (secretRef.current) secretRef.current.value = '';
    const config: Record<string, unknown> = kind === 'webhook' ? { url: url.trim() } : kind === 'email' ? emailConfig({ to, smtpHost, smtpPort, tls, from, username }) : {};
    if (secret) config[meta.secret.name] = secret;
    // Creating a channel, or changing where it delivers, needs a fresh password confirmation (the API answers 403 REAUTH_REQUIRED without one).
    const reauthToken = await ensure(channel ? 'Confirm your identity to change where this channel delivers.' : 'Confirm your identity to add a notification channel.');
    if (!reauthToken) {
      if (secretRef.current && secret) secretRef.current.value = secret; // cancelled: give the user's typed secret back instead of losing it
      return;
    }
    secret = '';
    try {
      if (channel) await m.patch.mutateAsync({ id: channel.id, name, events, config, reauthToken });
      else await m.create.mutateAsync({ kind, name, events, config, enabled: true, key: intent.key, reauthToken });
      intent.reset();
      toast({ tone: 'success', title: channel ? 'Channel updated' : 'Channel created', description: 'Secrets are stored write-only and never shown again.' });
      onClose();
    } catch (e) {
      fromError(e, 'Could not save the channel');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={channel ? `Edit ${channel.name}` : 'Add a notification channel'} width="max-w-xl"
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.create.isPending || m.patch.isPending} disabled={!name.trim() || events.length === 0}>Save channel</Button></>}>
      <form className="space-y-4" autoComplete="off" onSubmit={(e) => e.preventDefault()}>
        {!channel && (
          <fieldset>
            <legend className="mb-1.5 text-xs font-medium text-muted">Kind</legend>
            <div role="radiogroup" className="flex flex-wrap gap-2">
              {(Object.keys(KIND) as ChannelKind[]).map((k) => {
                const Icon = KIND[k].icon;
                return <button key={k} type="button" role="radio" aria-checked={kind === k} onClick={() => setKind(k)} className={cn('inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm', kind === k ? 'border-cyan bg-cyan/15 text-cyan-text' : 'border-line/25 text-muted hover:text-fg')}><Icon className="h-3.5 w-3.5" aria-hidden /> {KIND[k].label}</button>;
              })}
            </div>
          </fieldset>
        )}
        <Field label="Name" hint="A label for people: shown in rule lists and delivery logs.">{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} placeholder="On-call bridge" />}</Field>
        {kind === 'webhook' && <Field label="Endpoint URL" hint="https only. Deliveries are retried with backoff.">{(p) => <Input {...p} type="url" value={url} onChange={(e) => setUrl(e.target.value)} className="font-mono" placeholder="https://hooks.example.com/triagepilot" />}</Field>}
        {kind === 'email' && (
          <>
            <Field label="Recipients" hint="Comma-separated, up to 20 addresses.">{(p) => <Input {...p} value={to} onChange={(e) => setTo(e.target.value)} placeholder="soc-leads@acme.test" />}</Field>
            <Field label="From address" hint="The sender address on each mail. Your mail server must accept it.">{(p) => <Input {...p} type="email" value={from} onChange={(e) => setFrom(e.target.value)} placeholder="triagepilot@acme.test" />}</Field>
            <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_7rem_9rem]">
              <Field label="SMTP server" hint="A hostname the platform is allowed to reach.">{(p) => <Input {...p} value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} className="font-mono" placeholder="smtp.acme.test" />}</Field>
              <Field label="Port" hint="1 to 65535. Usually 587 for STARTTLS and 465 for SSL/TLS.">{(p) => <Input {...p} inputMode="numeric" value={smtpPort} onChange={(e) => setSmtpPort(e.target.value)} className="font-mono" />}</Field>
              <Field label="Encryption" hint="STARTTLS upgrades a normal connection to an encrypted one; SSL/TLS is encrypted from the start; None sends mail unencrypted.">{(p) => <Select {...p} value={tls} onChange={(e) => setTls(e.target.value)}><option value="starttls">STARTTLS</option><option value="ssl">SSL/TLS</option><option value="none">None (plain)</option></Select>}</Field>
            </div>
            <Field label="SMTP username (optional)" hint="Only if your mail server asks for a login.">{(p) => <Input {...p} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" className="font-mono" />}</Field>
          </>
        )}
        <SecretField label={meta.secret.label} hint={meta.secret.hint} isSet={isSet} inputRef={secretRef} name={`tp-ch-${meta.secret.name}`} />
        <fieldset>
          <legend className="mb-1.5 text-xs font-medium text-muted">Events</legend>
          <div className="grid gap-1.5 sm:grid-cols-2">
            {CHANNEL_EVENTS.map((ev) => (
              <label key={ev} className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={events.includes(ev)} onChange={(e) => setEvents(e.target.checked ? [...events, ev] : events.filter((x) => x !== ev))} className="h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" />
                {EVENT_LABEL[ev]} <span className="font-mono text-[11px] text-subtle">{ev}</span>
              </label>
            ))}
          </div>
        </fieldset>
      </form>
      {reauthDialog}
    </Dialog>
  );
}

function ChannelCard({ c, canEdit }: { c: NotificationChannel; canEdit: boolean }) {
  const m = useChannelMutations();
  const { toast, fromError } = useToast();
  const [edit, setEdit] = useState(false);
  const Icon = KIND[c.kind].icon;
  async function test() {
    try {
      const d = await m.test.mutateAsync({ id: c.id });
      toast(d.ok ? { tone: 'success', title: 'Test delivered', description: `${c.name}${d.http_status ? ` · HTTP ${d.http_status}` : ''}` } : { tone: 'error', title: 'Test failed', description: failureText(d.error_category) ?? `Status ${d.status}` });
    } catch (e) {
      fromError(e, 'Test could not run');
    }
  }
  async function toggle() {
    try {
      await m.patch.mutateAsync({ id: c.id, enabled: !c.enabled });
    } catch (e) {
      fromError(e, 'Could not change the channel');
    }
  }
  const ld = c.last_delivery;
  return (
    <li className="glass min-w-0 p-4" aria-label={`${c.name} channel`}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex items-center gap-2 font-medium"><Icon className="h-4 w-4 text-cyan-text" aria-hidden /> {c.name}</p>
          <p className="mt-0.5 truncate font-mono text-xs text-subtle">{c.kind === 'webhook' ? String(c.config.url ?? '') : c.kind === 'email' ? (c.config.to as string[] | undefined)?.join(', ') : 'Slack-compatible webhook'}</p>
        </div>
        <Pill tone={c.enabled ? 'ok' : 'neutral'}>{c.enabled ? 'Enabled' : 'Disabled'}</Pill>
      </div>
      <p className="mt-2 flex flex-wrap gap-1">{c.events.map((e) => <span key={e} className="rounded bg-fg/[0.07] px-1.5 py-0.5 font-mono text-[11px]">{e}</span>)}</p>
      <p className="mt-2 text-xs text-subtle">
        Last delivery: {ld ? <>{ld.status === 'delivered' ? <CheckCircle2 className="mr-0.5 inline h-3 w-3 text-ok" aria-hidden /> : <XCircle className="mr-0.5 inline h-3 w-3 text-sev-critical" aria-hidden />}{ld.status}{ld.http_status ? ` · HTTP ${ld.http_status}` : ''} · <Time iso={ld.at} /></> : 'never'}
        {' · '}secret {c.config[`${KIND[c.kind].secret.name}_set`] ? 'set' : 'not set'}
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <Button size="xs" onClick={() => void test()} loading={m.test.isPending} aria-label={`Send a test to ${c.name}`}><Send className="h-3 w-3" aria-hidden /> Test</Button>
        {canEdit && <Button size="xs" variant="ghost" onClick={() => setEdit(true)}>Edit</Button>}
        {canEdit && <Button size="xs" variant="ghost" onClick={() => void toggle()}>{c.enabled ? 'Disable' : 'Enable'}</Button>}
      </div>
      {edit && <ChannelDialog channel={c} onClose={() => setEdit(false)} />}
    </li>
  );
}

function RetryButton({ id }: { id: string }) {
  const s = useSession();
  const m = useChannelMutations();
  const { toast, fromError } = useToast();
  async function retry() {
    try {
      const d = await m.retryDelivery.mutateAsync({ id });
      toast(d.status === 'delivered' ? { tone: 'success', title: 'Delivered on retry' } : { tone: 'info', title: 'Retry queued', description: `Status ${d.status}.` });
    } catch (e) {
      fromError(e, 'Retry failed');
    }
  }
  return (
    <Tooltip content={s.can('manageNotifications') ? 'Send this delivery again' : denyReason.manageNotifications}>
      <span><Button size="xs" variant="ghost" onClick={() => void retry()} disabled={!s.can('manageNotifications')} loading={m.retryDelivery.isPending && m.retryDelivery.variables?.id === id} aria-label={`Retry delivery ${id}`}><RotateCcw className="h-3 w-3" aria-hidden /> Retry</Button></span>
    </Tooltip>
  );
}

function DeliveryLog() {
  const q = useDeliveries();
  return (
    <Panel title="Delivery log" icon={Send} bodyClassName="p-0">
      {q.isLoading ? <LoadingRows className="p-4" rows={3} /> : q.isError ? <ErrorState error={q.error} compact /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-sm" aria-label="Notification deliveries">
            <thead><tr className="border-b border-line/20 text-left">{['When', 'Channel', 'Event', 'Status', 'Attempts', 'Detail', ''].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {(q.data ?? []).map((d) => (
                <tr key={d.id} className="border-b border-line/10">
                  <td className="whitespace-nowrap px-4 py-1.5 text-xs text-subtle"><Time iso={d.created_at} /></td>
                  <td className="px-4 py-1.5 font-mono text-xs">{d.channel_id}</td>
                  <td className="px-4 py-1.5 font-mono text-xs">{d.event}{isTestDelivery(d) && <Pill tone="cyan" className="ml-2">Test</Pill>}</td>
                  <td className="px-4 py-1.5">
                    <Pill tone={deliveryTone(d.status)} title={deliveryStateText(d.status, d.attempts)}>{d.status}</Pill>
                    {d.status === 'retrying' && d.next_attempt_at && <span className="block text-[11px] text-subtle">next attempt <Time iso={d.next_attempt_at} /></span>}
                    {d.status === 'delivered' && d.delivered_at && <span className="block text-[11px] text-subtle"><Time iso={d.delivered_at} /></span>}
                  </td>
                  <td className="num px-4 py-1.5">{d.attempts}</td>
                  <td className="px-4 py-1.5 text-xs text-muted">
                    {d.summary && <span className="block text-fg">{d.summary}</span>}
                    {d.status !== 'delivered' && failureText(d.last_error_category)}{d.last_http_status ? ` HTTP ${d.last_http_status}` : ''}
                    {d.status === 'dead' && !isTestDelivery(d) && <span className="block text-subtle">Given up. Retry it once the destination works again.</span>}
                  </td>
                  <td className="px-2 py-1.5 text-right">{canRetryDelivery(d) && <RetryButton id={d.id} />}</td>
                </tr>
              ))}
              {!q.data?.length && <tr><td colSpan={7} className="px-4 py-3 text-subtle">No deliveries yet.</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function NotificationsPage() {
  const s = useSession();
  const q = useChannels(s.can('viewNotifications'));
  const [add, setAdd] = useState(false);
  const canEdit = s.can('manageNotifications');
  if (s.me && !s.can('viewNotifications')) return <><PageHeader eyebrow="Administration" title="Notifications" /><div className="glass"><EmptyState icon={BellRing} title="Restricted">{denyReason.viewNotifications}</EmptyState></div></>;
  return (
    <>
      <PageHeader eyebrow="Administration" title="Notifications" subtitle="Where pages, critical incidents and approvals are sent. Webhooks are HMAC-signed; every delivery is retried and logged."
        actions={<Tooltip content={canEdit ? 'Add a channel' : denyReason.manageNotifications}><span><Button variant="primary" onClick={() => setAdd(true)} disabled={!canEdit}><Plus className="h-4 w-4" aria-hidden /> Add channel</Button></span></Tooltip>} />
      {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <div className="glass"><ErrorState error={q.error} onRetry={() => void q.refetch()} /></div> : (
        <ul className="mb-4 grid gap-3 lg:grid-cols-2">{(q.data ?? []).map((c) => <ChannelCard key={c.id} c={c} canEdit={canEdit} />)}</ul>
      )}
      <DeliveryLog />
      {add && <ChannelDialog onClose={() => setAdd(false)} />}
    </>
  );
}
