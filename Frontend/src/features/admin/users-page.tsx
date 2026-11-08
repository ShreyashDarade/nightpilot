import { Bot, Building2, Copy, KeyRound, LogOut, MonitorSmartphone, ShieldOff, UserPlus, Users } from 'lucide-react';
import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { qkSessions, sessionMethodLabel, useUserSessions } from '@/api/hooks/account';
import { useAdminMutations, useAdminUsers, useScimTokens } from '@/api/hooks/admin';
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
import { useIntentKey } from '@/lib/domain/intent';
import { parseUserAgent } from '@/lib/domain/user-agent';
import { PortalSettingsPanel } from './portal-settings';
import { IDP_MANAGED_REASON, NO_LOCAL_PASSWORD_REASON, SERVICE_ACCOUNT_NOTE, SERVICE_PASSWORD_MIN, SERVICE_ROLE, denyReason, isServiceAccount, roleLabel, servicePasswordIssue, userChangeBlock } from '@/lib/auth/permissions';
import { ApiError } from '@/api/client';
import { API_URL } from '@/lib/config/env';

/** Where the IdP sends SCIM requests: <public URL>/scim/v2 (the API's origin; same-origin deployments use this one). */
const scimBase = () => `${API_URL || window.location.origin}/scim/v2`;

/** 409 guard reasons from the API, each with its own message. */
const GUARD_MESSAGE: Record<string, string> = {
  SELF_CHANGE: 'You cannot change your own admin role or disable your own account. Ask another admin.',
  LAST_ADMIN: 'This is the last active admin in this tenant. Make someone else an admin first.',
  IDP_MANAGED: IDP_MANAGED_REASON,
  EMAIL_EXISTS: 'A user with this email already exists in this tenant.',
};
export function adminConflictMessage(e: unknown): string | null {
  if (!(e instanceof ApiError) || e.status !== 409) return null;
  const d = e.details[0] as { reason?: string; rule?: string } | undefined;
  return GUARD_MESSAGE[d?.reason ?? ''] ?? null;
}
/** 422 NO_LOCAL_PASSWORD: the role change to a service account needs a local user that has a password. */
export function adminValidationMessage(e: unknown): string | null {
  if (!(e instanceof ApiError) || e.status !== 422) return null;
  const d = e.details[0] as { reason?: string } | undefined;
  return d?.reason === 'NO_LOCAL_PASSWORD' ? NO_LOCAL_PASSWORD_REASON : null;
}

const ROLES = Object.keys(roleLabel) as Role[];

function InviteDialog({ onClose }: { onClose: () => void }) {
  const m = useAdminMutations();
  const { toast, fromError } = useToast();
  const intent = useIntentKey();
  const { ensure, dialog } = useReauth();
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState<Role>('analyst_l1');
  const [password, setPassword] = useState('');
  const service = role === SERVICE_ROLE;
  const pwIssue = servicePasswordIssue(role, password);
  async function save() {
    let reauthToken: string | undefined;
    if (role === 'admin') {
      const t = await ensure('Confirm your identity to create an administrator.');
      if (!t) return;
      reauthToken = t;
    }
    try {
      await m.createUser.mutateAsync({ email: email.trim(), display_name: name.trim() || email.trim(), role, ...(service ? { password } : {}), key: intent.key, reauthToken });
      intent.reset();
      setPassword('');
      toast(service
        ? { tone: 'success', title: 'Service account created', description: `${email} can send data with the password you set. It cannot read anything. The change is audited.` }
        : { tone: 'success', title: 'User created', description: `${email} can sign in with single sign-on. The change is audited.` });
      onClose();
    } catch (e) {
      const g = adminConflictMessage(e);
      if (g) toast({ tone: 'error', title: 'Could not create the user', description: g, requestId: (e as ApiError).requestId });
      else fromError(e, service ? 'Could not create the service account' : 'Could not create the user');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={service ? 'Create a service account' : 'Invite a user'} description={service ? SERVICE_ACCOUNT_NOTE : 'With SSO, the user signs in through your identity provider; SCIM-provisioned users appear here automatically.'}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void save()} loading={m.createUser.isPending} disabled={!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !!pwIssue}>{service ? 'Create service account' : 'Create user'}</Button></>}>
      <div className="space-y-3">
        <Field label="Email">{(p) => <Input {...p} type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="analyst@acme.test" />}</Field>
        <Field label="Display name">{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="Role" hint={role === 'admin' ? 'Creating an administrator asks you to re-authenticate.' : undefined}>{(p) => <Select {...p} value={role} onChange={(e) => { setRole(e.target.value as Role); setPassword(''); }}>{ROLES.map((r) => <option key={r} value={r}>{roleLabel[r]}</option>)}</Select>}</Field>
        {service && (
          <Field label="Password (required)" hint={`At least ${SERVICE_PASSWORD_MIN} characters. The service sends this to sign in; it is not shown again.`} error={password ? pwIssue ?? undefined : undefined}>
            {(p) => <Input {...p} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />}
          </Field>
        )}
      </div>
      {dialog}
    </Dialog>
  );
}

/** One user's live sessions (users:manage, same tenant). The user-agent and address are what the server saw at sign-in; there is no location. */
function UserSessionsDialog({ user, onClose, onRevoke }: { user: AdminUser; onClose: () => void; onRevoke: () => void }) {
  const q = useUserSessions(user.id);
  const rows = q.data ?? [];
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`Sessions of ${user.display_name}`} description={user.email} width="max-w-4xl"
      footer={<><Button variant="ghost" onClick={onClose}>Close</Button><Button variant="danger" onClick={onRevoke} disabled={rows.length === 0}><LogOut className="h-4 w-4" aria-hidden /> Revoke all sessions</Button></>}>
      {q.isLoading ? <LoadingRows rows={3} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : rows.length === 0 ? <EmptyState icon={MonitorSmartphone} title="No active sessions" /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-sm" aria-label={`Sessions of ${user.email}`}>
            <thead><tr className="border-b border-line/20 text-left">{['Device', 'IP address', 'Sign-in method', 'Signed in', 'Last active', 'Expires'].map((h) => <th key={h} scope="col" className="label-caps px-3 py-2 font-medium">{h}</th>)}</tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="border-b border-line/10">
                  <td className="px-3 py-2 font-medium" title={r.user_agent ?? undefined}>{parseUserAgent(r.user_agent).label}</td>
                  <td className="px-3 py-2 font-mono text-xs">{r.ip ?? <span className="text-subtle">Unknown</span>}</td>
                  <td className="px-3 py-2"><Pill>{sessionMethodLabel(r.method)}</Pill></td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs text-subtle"><Time iso={r.created_at} /></td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs text-subtle"><Time iso={r.last_seen_at} /></td>
                  <td className="whitespace-nowrap px-3 py-2 text-xs text-subtle"><Time iso={r.expires_at} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Dialog>
  );
}

function UserRow({ u, all }: { u: AdminUser; all: AdminUser[] }) {
  const s = useSession();
  const m = useAdminMutations();
  const { toast, fromError } = useToast();
  const revokeKey = useIntentKey();
  const { ensure, dialog } = useReauth();
  const qc = useQueryClient();
  const [viewSessions, setViewSessions] = useState(false);
  const [toService, setToService] = useState(false);
  const me = s.userId;
  const service = isServiceAccount(u);
  async function patch(change: { role?: Role; status?: 'active' | 'disabled' }, label: string) {
    const blocked = userChangeBlock(u, change, me, all);
    if (blocked) return toast({ tone: 'error', title: 'Not allowed', description: blocked });
    let reauthToken: string | undefined;
    if (change.role && change.role !== u.role && (change.role === 'admin' || u.role === 'admin')) {
      const t = await ensure(`Confirm your identity to ${change.role === 'admin' ? 'make' : 'remove'} an administrator.`);
      if (!t) return;
      reauthToken = t;
    }
    try {
      await m.patchUser.mutateAsync({ id: u.id, ...change, reauthToken });
      toast({ tone: 'success', title: label, description: `${u.email}. Recorded in the audit log.` });
    } catch (e) {
      const g = adminConflictMessage(e) ?? adminValidationMessage(e);
      if (g) toast({ tone: 'error', title: 'Change refused', description: g, requestId: (e as ApiError).requestId });
      else fromError(e, 'Change refused');
    }
  }
  function chooseRole(r: Role) {
    if (r === SERVICE_ROLE && u.role !== SERVICE_ROLE) setToService(true); // taking the console away from a person needs a second look
    else void patch({ role: r }, 'Role changed');
  }
  async function revoke() {
    try {
      const r = await m.revokeSessions.mutateAsync({ id: u.id, key: revokeKey.key });
      revokeKey.reset();
      toast({ tone: 'success', title: 'Sessions revoked', description: `${r.revoked} active session${r.revoked === 1 ? '' : 's'} for ${u.email} ended. Refresh tokens are invalidated.` });
      void qc.invalidateQueries({ queryKey: qkSessions.user(u.id) });
    } catch (e) {
      fromError(e, 'Could not revoke sessions');
    }
  }
  const demoteBlock = userChangeBlock(u, { role: 'soc_manager' }, me, all);
  const idpManaged = u.source === 'oidc' || u.source === 'scim';
  const disableBlock = userChangeBlock(u, { status: 'disabled' }, me, all);
  return (
    <tr className="border-b border-line/10 align-middle">
      <td className="px-4 py-2">
        <span className="block font-medium">{u.display_name}{u.id === me && <span className="ml-1.5 text-xs text-subtle">(you)</span>}{service && <Pill tone="cyan" title={SERVICE_ACCOUNT_NOTE} className="ml-2 align-middle"><Bot className="h-3 w-3" aria-hidden /> Service account</Pill>}</span>
        <span className="block font-mono text-xs text-subtle">{u.email}</span>
      </td>
      <td className="px-4 py-2">
        <Tooltip content={idpManaged ? IDP_MANAGED_REASON : u.role === 'admin' && demoteBlock ? demoteBlock : 'Change role'}>
          <span>
            <Select aria-label={`Role for ${u.email}`} value={u.role} disabled={idpManaged} className="h-8 w-48 py-1 text-xs" onChange={(e) => chooseRole(e.target.value as Role)}>
              {ROLES.map((r) => <option key={r} value={r} disabled={u.role === 'admin' && r !== 'admin' && !!demoteBlock}>{roleLabel[r]}</option>)}
            </Select>
          </span>
        </Tooltip>
      </td>
      <td className="px-4 py-2"><Pill tone={u.status === 'active' ? 'ok' : 'neutral'} title="Status applies to this tenant only; the user's other tenants are unaffected.">{u.status === 'active' ? 'active in this tenant' : 'disabled in this tenant'}</Pill></td>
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
          <Button size="xs" variant="ghost" onClick={() => setViewSessions(true)} aria-label={`View sessions for ${u.email}`}><MonitorSmartphone className="h-3 w-3" aria-hidden /> Sessions</Button>
          <Button size="xs" variant="ghost" onClick={() => void revoke()} aria-label={`Revoke sessions for ${u.email}`}><LogOut className="h-3 w-3" aria-hidden /> Revoke sessions</Button>
        </div>
        {viewSessions && <UserSessionsDialog user={u} onClose={() => setViewSessions(false)} onRevoke={() => void revoke()} />}
        {toService && (
          <Dialog open onOpenChange={(o) => !o && setToService(false)} title={`Make ${u.email} a service account?`} description={SERVICE_ACCOUNT_NOTE}
            footer={<><Button variant="ghost" onClick={() => setToService(false)}>Cancel</Button><Button variant="danger" onClick={() => { setToService(false); void patch({ role: SERVICE_ROLE }, 'Changed to a service account'); }}>Make service account</Button></>}>
            <p className="text-sm">{u.display_name} will lose access to the console. This works only for a local account that has a password; the API refuses it otherwise. The change is audited.</p>
          </Dialog>
        )}
        {dialog}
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
      <p className="border-b border-line/15 px-4 py-2 text-xs text-muted">Every change is audited. Role and status are per tenant. You can’t demote or disable yourself, the last active admin can’t be removed, and roles of SSO/SCIM users come from your identity provider. Granting or removing admin asks you to re-authenticate.</p>
      {q.isLoading ? <LoadingRows className="p-4" /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? <EmptyState icon={Users} title="No users" /> : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[900px] text-sm" aria-label="Users">
            <thead><tr className="border-b border-line/20 text-left">{['User', 'Role', 'Status (this tenant)', 'Source', 'Last sign-in', 'Actions'].map((h) => <th key={h} scope="col" className="label-caps px-4 py-2 font-medium">{h}</th>)}</tr></thead>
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
    <Dialog open onOpenChange={(o) => !o && onClose()} title="SCIM token created" dismissible={false} description="Copy it now: it is shown only once. Afterwards only its last 4 characters are visible."
      footer={<Button variant="primary" onClick={onClose}>I’ve stored it</Button>}>
      <div className="flex items-center gap-2 rounded-lg border border-warn/40 bg-warn/10 p-3">
        <code className="min-w-0 flex-1 break-all font-mono text-xs" aria-label="New SCIM token">{token.token}</code>
        <Button size="xs" onClick={() => void navigator.clipboard?.writeText(token.token ?? '').then(() => setCopied(true))}><Copy className="h-3 w-3" aria-hidden /> {copied ? 'Copied' : 'Copy'}</Button>
      </div>
      <p className="mt-3 text-xs text-subtle">In your identity provider, set the SCIM base URL to <span className="font-mono" data-testid="scim-base-url">{scimBase()}</span> and use this as the bearer token.</p>
    </Dialog>
  );
}

function NewScimDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (t: ScimToken) => void }) {
  const m = useAdminMutations();
  const { fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const createKey = useIntentKey();
  const [name, setName] = useState('');
  const [defaultRole, setDefaultRole] = useState<Role>('analyst_l1');
  const [allowAdmin, setAllowAdmin] = useState(false);
  async function create() {
    const token = await ensure('Confirm your identity to create a SCIM provisioning token.');
    if (!token) return;
    try {
      const t = await m.createScim.mutateAsync({ name: name.trim(), default_role: defaultRole, allow_admin: allowAdmin, key: createKey.key, reauthToken: token });
      createKey.reset();
      onCreated(t);
      onClose();
    } catch (e) {
      fromError(e, 'Could not create a SCIM token');
    }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title="New SCIM token" description="One token per identity provider. It is shown once after creation."
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="primary" onClick={() => void create()} loading={m.createScim.isPending}><KeyRound className="h-4 w-4" aria-hidden /> Create token</Button></>}>
      <div className="space-y-3">
        <Field label="Name" hint="A name for the identity provider (IdP) this token belongs to, for example Okta, Entra ID or Keycloak.">{(p) => <Input {...p} value={name} onChange={(e) => setName(e.target.value)} placeholder="Okta" />}</Field>
        <Field label="Default role" hint="For provisioned users that arrive without a mapped group.">{(p) => <Select {...p} value={defaultRole} onChange={(e) => setDefaultRole(e.target.value as Role)}>{ROLES.filter((r) => r !== 'admin' && r !== SERVICE_ROLE).map((r) => <option key={r} value={r}>{roleLabel[r]}</option>)}</Select>}</Field>
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" checked={allowAdmin} onChange={(e) => setAllowAdmin(e.target.checked)} className="mt-0.5 h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" />
          <span>Allow this token to grant the admin role <span className="block text-xs text-subtle">Off by default: without it, the IdP cannot put anyone into the admin role.</span></span>
        </label>
        {allowAdmin && <p role="alert" className="rounded-lg border border-warn/40 bg-warn/10 p-2 text-xs text-warn">Anyone holding this token, or able to edit groups in your IdP, can then create administrators for this tenant. Keep it off unless your IdP is the source of truth for admins.</p>}
      </div>
      {dialog}
    </Dialog>
  );
}

function ScimTab() {
  const q = useScimTokens();
  const m = useAdminMutations();
  const { toast, fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const [adding, setAdding] = useState(false);
  const [fresh, setFresh] = useState<ScimToken | null>(null);
  async function revoke(t: ScimToken) {
    const token = await ensure(`Confirm your identity to revoke the SCIM token ending ${t.last4}.`);
    if (!token) return;
    try {
      await m.revokeScim.mutateAsync({ id: t.id, reauthToken: token });
      toast({ tone: 'success', title: 'SCIM token revoked', description: `Token ••••${t.last4} no longer authenticates.` });
    } catch (e) {
      fromError(e, 'Could not revoke the token');
    }
  }
  return (
    <Panel title="SCIM 2.0 provisioning" icon={KeyRound} actions={<Button size="sm" variant="primary" onClick={() => setAdding(true)}><KeyRound className="h-3.5 w-3.5" aria-hidden /> New token</Button>}>
      <p className="mb-3 text-xs text-muted">Your IdP provisions users and groups at <span className="font-mono">{scimBase()}</span> with a per-tenant bearer token. Groups are this tenant’s roles; removing a user from a group removes their access.</p>
      {q.isLoading ? <LoadingRows rows={2} /> : q.isError ? <ErrorState error={q.error} compact onRetry={() => void q.refetch()} /> : (
        <ul className="divide-y divide-line/10 rounded-lg border border-line/20">
          {(q.data ?? []).map((t) => (
            <li key={t.id} className="flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
              {t.name && <span className="font-medium">{t.name}</span>}
              <span className="font-mono">•••• {t.last4}</span>
              {t.default_role && <Pill>default {roleLabel[t.default_role] ?? t.default_role}</Pill>}
              {t.allow_admin && <Pill tone="warn">may grant admin</Pill>}
              <span className="text-xs text-subtle">created <Time iso={t.created_at} />{t.created_by && <> by {t.created_by}</>}{t.last_used_at && <> · last used <Time iso={t.last_used_at} /></>}</span>
              {t.revoked_at ? <Pill tone="neutral" className="ml-auto">Revoked <Time iso={t.revoked_at} /></Pill> : <Button size="xs" variant="ghost" className="ml-auto" onClick={() => void revoke(t)} aria-label={`Revoke token ending ${t.last4}`}>Revoke</Button>}
            </li>
          ))}
          {!q.data?.length && <li className="px-3 py-3 text-sm text-subtle">No tokens yet.</li>}
        </ul>
      )}
      {adding && <NewScimDialog onClose={() => setAdding(false)} onCreated={setFresh} />}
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
          <TabsTrigger value="portal"><Building2 className="h-4 w-4" aria-hidden /> Customer portal</TabsTrigger>
        </TabsList>
        <TabsContent value="users" className="pt-5 outline-none"><UsersTab /></TabsContent>
        <TabsContent value="scim" className="pt-5 outline-none"><ScimTab /></TabsContent>
        <TabsContent value="portal" className="pt-5 outline-none"><PortalSettingsPanel /></TabsContent>
      </Tabs>
    </>
  );
}
