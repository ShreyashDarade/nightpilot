import { Copy, KeyRound, LogOut, ShieldOff, UserPlus, Users } from 'lucide-react';
import { useState } from 'react';
import { useAdminMutations, useAdminUsers, useScimTokens } from '@/api/hooks-p4';
import type { AdminUser, Role, ScimToken } from '@/api/types';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { useReauth } from '@/components/reauth';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Dialog, Tabs, TabsContent, TabsList, TabsTrigger, Tooltip } from '@/components/ui/overlay';
import { useIntentKey } from '@/lib/intent';
import { denyReason, roleLabel, userChangeBlock } from '@/lib/permissions';

const ROLES = Object.keys(roleLabel) as Role[];

function InviteDialog({ onClose }: { onClose: () => void }) {
  const m = useAdminMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState<Role>('analyst_l1');
  async function save() {
    try {
      await m.createUser.mutateAsync({ email: email.trim(), display_name: name.trim() || email.trim(), role, key: intent.key });
      intent.reset();
      toast({ tone: 'success', title: 'User created', description: `${email} can sign in with single sign-on. The change is audited.` });
      onClose();
    } catch (e) {
      fromError(e, 'Could not create the user');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="Invite a user" description="With SSO, the user signs in through your identity provider; SCIM-provisioned users appear here automatically."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.createUser.isPending} disabled={!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)}>Create user</Button></>}>
      <div className="space-y-3">
        <Field label="Email">{(p) => <Input {...p} type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="analyst@acme.test" />}</Field>
        <Field label="Display name">{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="Role">{(p) => <Select {...p} value={role} onChange={(e) => setRole(e.target.value as Role)}>{ROLES.map((r) => <option key={r} value={r}>{roleLabel[r]}</option>)}</Select>}</Field>
      </div>
    </Dialog>
  );
}

function UserRow({ u, all }: { u: AdminUser; all: AdminUser[] }) {
  const s = useSession();
  const m = useAdminMutations();
  const { toast, fromError } = useToast();
  const revokeKey = useIntentKey();
  const me = s.userId;
  async function patch(change: { role?: Role; status?: 'active' | 'disabled' }, label: string) {
    const blocked = userChangeBlock(u, change, me, all);
    if (blocked) return toast({ tone: 'error', title: 'Not allowed', description: blocked });
    try {
      await m.patchUser.mutateAsync({ id: u.id, ...change });
      toast({ tone: 'success', title: label, description: `${u.email}. Recorded in the audit log.` });
    } catch (e) {
      fromError(e, 'Change refused');
    }
  }
  async function revoke() {
    try {
      const r = await m.revokeSessions.mutateAsync({ id: u.id, key: revokeKey.key });
      revokeKey.reset();
      toast({ tone: 'success', title: 'Sessions revoked', description: `${r.revoked} active session${r.revoked === 1 ? '' : 's'} for ${u.email} ended. Refresh tokens are invalidated.` });
    } catch (e) {
      fromError(e, 'Could not revoke sessions');
    }
  }
  const demoteBlock = userChangeBlock(u, { role: 'soc_manager' }, me, all);
  const disableBlock = userChangeBlock(u, { status: 'disabled' }, me, all);
  return (
    <tr className="border-b border-line/10 align-middle">
      <td className="px-4 py-2">
        <span className="block font-medium">{u.display_name}{u.id === me && <span className="ml-1.5 text-xs text-subtle">(you)</span>}</span>
        <span className="block font-mono text-xs text-subtle">{u.email}</span>
      </td>
      <td className="px-4 py-2">
        <Tooltip content={u.role === 'admin' && demoteBlock ? demoteBlock : 'Change role'}>
          <span>
            <Select aria-label={`Role for ${u.email}`} value={u.role} className="h-8 w-48 py-1 text-xs" onChange={(e) => void patch({ role: e.target.value as Role }, 'Role changed')}>
              {ROLES.map((r) => <option key={r} value={r} disabled={u.role === 'admin' && r !== 'admin' && !!demoteBlock}>{roleLabel[r]}</option>)}
            </Select>
          </span>
        </Tooltip>
      </td>
      <td className="px-4 py-2"><Pill tone={u.status === 'active' ? 'ok' : 'neutral'}>{u.status}</Pill></td>
      <td className="px-4 py-2"><Pill>{u.source}</Pill></td>
      <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={u.last_login_at} /></td>
      <td className="px-4 py-2">
        <div className="flex flex-wrap gap-1.5">
          {u.status === 'active' ? (
            <Tooltip content={disableBlock ?? 'Disable sign-in and end sessions'}>
              <span><Button size="xs" variant="ghost" disabled={!!disableBlock} onClick={() => void patch({ status: 'disabled' }, 'User disabled')} aria-label={`Disable ${u.email}`}><ShieldOff className="h-3 w-3" aria-hidden /> Disable</Button></span>
            </Tooltip>
          ) : (
            <Button size="xs" variant="ghost" onClick={() => void patch({ status: 'active' }, 'User re-enabled')} aria-label={`Enable ${u.email}`}>Enable</Button>
          )}
          <Button size="xs" variant="ghost" onClick={() => void revoke()} aria-label={`Revoke sessions for ${u.email}`}><LogOut className="h-3 w-3" aria-hidden /> Revoke sessions</Button>
        </div>
      </td>
    </tr>
  );
}

function UsersTab() {
  const q = useAdminUsers();
  const [invite, setInvite] = useState(false);
  const rows = q.data ?? [];
  return (
    <Panel title={`Users (${rows.length})`} icon={Users} bodyClassName="p-0" actions={<Button size="sm" variant="primary" onClick={() => setInvite(true)}><UserPlus className="h-3.5 w-3.5" aria-hidden /> Invite user</Button>}>
      <p className="border-b border-line/15 px-4 py-2 text-xs text-muted">Every change is audited. You can’t demote or disable yourself, and the last active admin can’t be removed.</p>
      {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? <EmptyState icon={Users} title="No users" /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px] text-sm" aria-label="Users">
            <thead><tr className="border-b border-line/20 text-left">{['User', 'Role', 'Status', 'Source', 'Last sign-in', 'Actions'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>{rows.map((u) => <UserRow key={u.id} u={u} all={rows} />)}</tbody>
          </table>
        </div>
      )}
      {invite && <InviteDialog onClose={() => setInvite(false)} />}
    </Panel>
  );
}

/** The new token is held only in this component's state while the dialog is open; closing drops it for good. */
function NewTokenDialog({ token, onClose }: { token: ScimToken; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="SCIM token created" description="Copy it now: it is shown only once. Afterwards only its last 4 characters are visible."
      footer={<Button variant="primary" onClick={onClose}>I’ve stored it</Button>}>
      <div className="flex items-center gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3">
        <code className="min-w-0 flex-1 break-all font-mono text-xs" aria-label="New SCIM token">{token.token}</code>
        <Button size="xs" onClick={() => void navigator.clipboard?.writeText(token.token ?? '').then(() => setCopied(true))}><Copy className="h-3 w-3" aria-hidden /> {copied ? 'Copied' : 'Copy'}</Button>
      </div>
      <p className="mt-3 text-xs text-subtle">Use it as the bearer token for <span className="font-mono">/scim/v2/Users</span> and <span className="font-mono">/scim/v2/Groups</span> in your identity provider.</p>
    </Dialog>
  );
}

function ScimTab() {
  const q = useScimTokens();
  const m = useAdminMutations();
  const { toast, fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const createKey = useIntentKey();
  const [fresh, setFresh] = useState<ScimToken | null>(null);
  async function create() {
    const token = await ensure('Confirm your identity to create a SCIM provisioning token.');
    if (!token) return;
    try {
      const t = await m.createScim.mutateAsync({ key: createKey.key, reauthToken: token });
      createKey.reset();
      setFresh(t);
    } catch (e) {
      fromError(e, 'Could not create a SCIM token');
    }
  }
  async function revoke(t: ScimToken) {
    try {
      await m.revokeScim.mutateAsync({ id: t.id });
      toast({ tone: 'success', title: 'SCIM token revoked', description: `Token ••••${t.last4} no longer authenticates.` });
    } catch (e) {
      fromError(e, 'Could not revoke the token');
    }
  }
  return (
    <Panel title="SCIM 2.0 provisioning" icon={KeyRound} actions={<Button size="sm" variant="primary" onClick={() => void create()} loading={m.createScim.isPending}><KeyRound className="h-3.5 w-3.5" aria-hidden /> New token</Button>}>
      <p className="mb-3 text-xs text-muted">Your IdP provisions users and groups at <span className="font-mono">/scim/v2</span> with a per-tenant bearer token. Groups map to roles through the tenant’s role map.</p>
      {q.isLoading ? <LoadingRows rows={2} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : (
        <ul className="divide-y divide-line/10 rounded-lg border border-line/20">
          {(q.data ?? []).map((t) => (
            <li key={t.id} className="flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
              <span className="font-mono">•••• {t.last4}</span>
              <span className="text-xs text-subtle">created <Time iso={t.created_at} />{t.created_by && <> by {t.created_by}</>}</span>
              {t.revoked_at ? <Pill tone="neutral" className="ml-auto">Revoked <Time iso={t.revoked_at} /></Pill> : <Button size="xs" variant="ghost" className="ml-auto" onClick={() => void revoke(t)} aria-label={`Revoke token ending ${t.last4}`}>Revoke</Button>}
            </li>
          ))}
          {!q.data?.length && <li className="px-3 py-3 text-sm text-subtle">No tokens yet.</li>}
        </ul>
      )}
      {fresh && <NewTokenDialog token={fresh} onClose={() => setFresh(null)} />}
      {dialog}
    </Panel>
  );
}

export function UsersAccessPage() {
  const s = useSession();
  if (s.me && !s.can('manageUsers')) {
    return <><PageHeader eyebrow="Administration" title="Users & access" /><div className="glass"><EmptyState icon={Users} title="Restricted">{denyReason.manageUsers}</EmptyState></div></>;
  }
  return (
    <>
      <PageHeader eyebrow="Administration" title="Users & access" subtitle="Who can sign in, with which role, and how your identity provider provisions them." />
      <Tabs defaultValue="users">
        <TabsList aria-label="Access views">
          <TabsTrigger value="users"><Users className="h-4 w-4" aria-hidden /> Users & roles</TabsTrigger>
          <TabsTrigger value="scim"><KeyRound className="h-4 w-4" aria-hidden /> SCIM tokens</TabsTrigger>
        </TabsList>
        <TabsContent value="users" className="pt-5 outline-none"><UsersTab /></TabsContent>
        <TabsContent value="scim" className="pt-5 outline-none"><ScimTab /></TabsContent>
      </Tabs>
    </>
  );
}
